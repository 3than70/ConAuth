"""Client ID Metadata Document fetch and validation."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import ssl
from datetime import timedelta
from typing import Any
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from conauth.db import CimdCache, OAuthClient, utcnow
from conauth.oauth.helpers import normalize_grant_types, parse_redirect_uris, redirect_uri_allowed
from conauth.ratelimit import FetchLimiter
from conauth.settings import Settings

MAX_CIMD_BYTES = 64 * 1024
CACHE_TTL = timedelta(minutes=10)
FETCH_TIMEOUT = 5.0
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
SPECIAL_USE_NETWORKS = (
    CGNAT_NETWORK,
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.88.99.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("2001::/32"),
    ipaddress.ip_network("2001:2::/48"),
    ipaddress.ip_network("2001:10::/28"),
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("2002::/16"),
)

_fetch_limiter: FetchLimiter | None = None


class CimdError(ValueError):
    pass


def is_cimd_client_id(client_id: str) -> bool:
    return client_id.startswith("https://") or client_id.startswith("http://")


def reset_cimd_limiter() -> None:
    global _fetch_limiter
    _fetch_limiter = None


def _limiter(settings: Settings) -> FetchLimiter:
    global _fetch_limiter
    if _fetch_limiter is None or _fetch_limiter.limit != settings.cimd_fetch_limit:
        _fetch_limiter = FetchLimiter(settings.cimd_fetch_limit, settings.cimd_fetch_window_seconds)
    return _fetch_limiter


def validate_client_id_url(client_id: str, settings: Settings) -> None:
    parsed = urlparse(client_id)
    if parsed.scheme == "https":
        pass
    elif parsed.scheme == "http" and settings.cimd_http_allowed():
        pass
    else:
        raise CimdError("CIMD client_id must be an HTTPS URL")
    if not parsed.path or parsed.path == "/":
        raise CimdError("CIMD client_id must contain a path")
    if parsed.fragment or parsed.username or parsed.password:
        raise CimdError("CIMD client_id must not contain credentials or a fragment")
    if any(part in {".", ".."} for part in parsed.path.split("/")):
        raise CimdError("CIMD client_id must not contain dot path segments")
    if not parsed.hostname:
        raise CimdError("CIMD client_id is missing a host")
    if not settings.cimd_private_allowed():
        resolve_public_addresses(parsed.hostname)


def resolve_public_addresses(hostname: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    addresses = resolve_host_addresses(hostname)
    for ip in addresses:
        if not is_global_unicast(ip):
            raise CimdError("CIMD client_id resolved to a non-public address")
    return addresses


def resolve_host_addresses(hostname: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if not hostname:
        raise CimdError("CIMD client_id is missing a host")
    lowered = hostname.lower().rstrip(".")
    if lowered in {"localhost", "127.0.0.1", "::1"}:
        literal = _parse_literal(hostname)
        if literal is not None:
            return [literal]
        raise CimdError("CIMD client_id must not target localhost")
    literal = _parse_literal(hostname)
    if literal is not None:
        return [literal]
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise CimdError(f"unable to resolve CIMD host: {hostname}") from exc
    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    seen: set[str] = set()
    for info in infos:
        ip = normalize_ip(ipaddress.ip_address(info[4][0]))
        key = str(ip)
        if key not in seen:
            seen.add(key)
            addresses.append(ip)
    if not addresses:
        raise CimdError(f"unable to resolve CIMD host: {hostname}")
    return addresses


def normalize_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_global_unicast(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    address = normalize_ip(ip)
    if (
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or address.is_loopback
        or address.is_link_local
        or address.is_private
    ):
        return False
    return not any(address in network for network in SPECIAL_USE_NETWORKS if address.version == network.version)


def _parse_literal(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return normalize_ip(ipaddress.ip_address(hostname))
    except ValueError:
        return None


def _parse_document(client_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    if payload.get("client_id") != client_id:
        raise CimdError("CIMD client_id does not match document URL")
    redirect_uris = payload.get("redirect_uris")
    if not isinstance(redirect_uris, list) or not redirect_uris:
        raise CimdError("CIMD document must include redirect_uris")
    for uri in redirect_uris:
        if not isinstance(uri, str) or not redirect_uri_allowed(uri):
            raise CimdError("CIMD redirect_uri is not allowed")
    method = payload.get("token_endpoint_auth_method") or "none"
    # ChatGPT prefers private_key_jwt but also lists "none", and picks a method the server
    # advertises. ConAuth does not advertise private_key_jwt, so "none" is the one in use.
    supported = payload.get("token_endpoint_auth_methods_supported")
    if method == "private_key_jwt" and isinstance(supported, list) and "none" in supported:
        method = "none"
    if method == "private_key_jwt":
        raise CimdError("CIMD private_key_jwt is not supported")
    if method != "none":
        raise CimdError("CIMD clients cannot use shared-secret authentication")
    if payload.get("client_secret"):
        raise CimdError("CIMD documents must not include client_secret")
    # The document describes the client to every authorization server, so it may list
    # grants ConAuth does not offer. Claude's lists jwt-bearer. Keep the supported ones.
    grant_types = normalize_grant_types(payload.get("grant_types"), ignore_unsupported=True)
    if grant_types is None:
        raise CimdError("CIMD grant_types are not supported")
    return {
        "client_id": client_id,
        "client_name": str(payload.get("client_name") or urlparse(client_id).hostname or "CIMD client"),
        "redirect_uris": [str(uri) for uri in redirect_uris],
        "token_endpoint_auth_method": "none",
        "grant_types": [] if payload.get("grant_types") is None else grant_types,
    }


def _json_content_type(value: str) -> bool:
    media = value.split(";", 1)[0].strip().lower()
    return media == "application/json" or media.endswith("+json")


async def fetch_cimd(client_id: str, settings: Settings) -> dict[str, Any]:
    validate_client_id_url(client_id, settings)
    limiter = _limiter(settings)
    if not limiter.allow("global") or not limiter.allow(f"client:{client_id}"):
        raise CimdError("CIMD fetch rate limit exceeded")
    status, headers, body = await _pinned_get(client_id, settings)
    if status != 200:
        raise CimdError(f"CIMD fetch failed with HTTP {status}")
    content_type = headers.get("content-type", "")
    if not _json_content_type(content_type):
        raise CimdError("CIMD document must be served as JSON")
    if len(body) > MAX_CIMD_BYTES:
        raise CimdError("CIMD document is too large")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CimdError("CIMD document is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise CimdError("CIMD document must be a JSON object")
    return _parse_document(client_id, payload)


async def _pinned_get(client_id: str, settings: Settings) -> tuple[int, dict[str, str], bytes]:
    parsed = urlparse(client_id)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if settings.cimd_private_allowed():
        addresses = resolve_host_addresses(hostname)
        if hostname.lower() in {"localhost"} and not addresses:
            raise CimdError("CIMD client_id must not target localhost")
    else:
        addresses = resolve_public_addresses(hostname)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    display_host = f"[{hostname}]" if ":" in hostname else hostname
    host_header = display_host if parsed.port is None else f"{display_host}:{parsed.port}"
    last_error: Exception | None = None
    for address in addresses:
        try:
            return await asyncio.wait_for(
                _connect_and_read(parsed.scheme, hostname, host_header, port, address, path, addresses, settings),
                timeout=FETCH_TIMEOUT,
            )
        except CimdError:
            raise
        except Exception as exc:  # noqa: BLE001
            last_error = exc
    raise CimdError("CIMD fetch failed") from last_error


async def _connect_and_read(
    scheme: str,
    hostname: str,
    host_header: str,
    port: int,
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    path: str,
    pinned: list[ipaddress.IPv4Address | ipaddress.IPv6Address],
    settings: Settings,
) -> tuple[int, dict[str, str], bytes]:
    ssl_context = None
    server_hostname = None
    if scheme == "https":
        ssl_context = ssl.create_default_context()
        server_hostname = hostname
    reader, writer = await asyncio.open_connection(
        str(address),
        port,
        ssl=ssl_context,
        server_hostname=server_hostname,
    )
    try:
        _recheck_peer(writer, pinned, settings)
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "Accept: application/json\r\n"
            "Connection: close\r\n"
            "User-Agent: conauth-cimd\r\n"
            "\r\n"
        )
        writer.write(request.encode("ascii"))
        await writer.drain()
        return await _read_http_response(reader)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass


def _recheck_peer(
    writer: asyncio.StreamWriter,
    pinned: list[ipaddress.IPv4Address | ipaddress.IPv6Address],
    settings: Settings,
) -> None:
    peer = writer.get_extra_info("peername")
    if not peer:
        raise CimdError("CIMD connection peer is unknown")
    peer_ip = normalize_ip(ipaddress.ip_address(peer[0]))
    pinned_set = {normalize_ip(item) for item in pinned}
    if peer_ip not in pinned_set:
        raise CimdError("CIMD connection did not use the pinned address")
    if not settings.cimd_private_allowed() and not is_global_unicast(peer_ip):
        raise CimdError("CIMD client_id resolved to a non-public address")
    ssl_object = writer.get_extra_info("ssl_object")
    if ssl_object is not None and not ssl_object.getpeercert():
        raise CimdError("CIMD TLS peer certificate is missing")


async def _read_http_response(reader: asyncio.StreamReader) -> tuple[int, dict[str, str], bytes]:
    try:
        header_bytes = await reader.readuntil(b"\r\n\r\n")
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
        raise CimdError("CIMD fetch returned an invalid HTTP response") from exc
    try:
        header_text = header_bytes.decode("iso-8859-1")
    except UnicodeDecodeError as exc:
        raise CimdError("CIMD response headers are invalid") from exc
    lines = header_text.split("\r\n")
    if not lines or not lines[0].startswith("HTTP/"):
        raise CimdError("CIMD fetch returned an invalid HTTP response")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise CimdError("CIMD fetch returned an invalid HTTP status")
    status = int(parts[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()
    body = await _read_body(reader, headers)
    return status, headers, body


async def _read_body(reader: asyncio.StreamReader, headers: dict[str, str]) -> bytes:
    encoding = headers.get("transfer-encoding", "").lower()
    if "chunked" in encoding:
        return await _read_chunked(reader)
    length_header = headers.get("content-length")
    if length_header is not None:
        try:
            length = int(length_header)
        except ValueError as exc:
            raise CimdError("CIMD Content-Length is invalid") from exc
        if length > MAX_CIMD_BYTES:
            raise CimdError("CIMD document is too large")
        try:
            body = await reader.readexactly(length) if length else b""
        except asyncio.IncompleteReadError as exc:
            raise CimdError("CIMD fetch ended before the document was complete") from exc
        return body
    body = bytearray()
    while True:
        chunk = await reader.read(4096)
        if not chunk:
            break
        body.extend(chunk)
        if len(body) > MAX_CIMD_BYTES:
            raise CimdError("CIMD document is too large")
    return bytes(body)


async def _read_chunked(reader: asyncio.StreamReader) -> bytes:
    body = bytearray()
    while True:
        line = await reader.readline()
        if not line:
            raise CimdError("CIMD chunked response ended early")
        size_text = line.split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError as exc:
            raise CimdError("CIMD chunked response is invalid") from exc
        if size == 0:
            await reader.readline()
            break
        if len(body) + size > MAX_CIMD_BYTES:
            raise CimdError("CIMD document is too large")
        body.extend(await reader.readexactly(size))
        await reader.readexactly(2)
    return bytes(body)


async def resolve_client(session: Session, client_id: str, settings: Settings) -> OAuthClient | None:
    existing = session.get(OAuthClient, client_id)
    if existing and existing.revoked_at is None and existing.registration_type != "cimd":
        return existing
    if not is_cimd_client_id(client_id):
        return existing if existing and existing.revoked_at is None else None

    cache = session.get(CimdCache, client_id)
    now = utcnow()
    document: dict[str, Any] | None = None
    if cache is not None:
        expires = cache.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=now.tzinfo)
        if expires > now:
            document = json.loads(cache.document)
        else:
            session.delete(cache)
            cache = None
    if document is None:
        document = await fetch_cimd(client_id, settings)
        cache_row = cache or CimdCache(client_id=client_id, document="{}", expires_at=now)
        cache_row.document = json.dumps(document)
        cache_row.fetched_at = now
        cache_row.expires_at = now + CACHE_TTL
        session.merge(cache_row)

    client = existing or OAuthClient(client_id=client_id)
    client.client_name = document["client_name"]
    client.redirect_uris = json.dumps(document["redirect_uris"])
    client.token_endpoint_auth_method = document["token_endpoint_auth_method"]
    client.grant_types = json.dumps(document.get("grant_types") or [])
    client.registration_type = "cimd"
    client.client_secret_hash = None
    session.merge(client)
    session.flush()
    return client


def redirect_registered(client: OAuthClient, redirect_uri: str) -> bool:
    return redirect_uri in parse_redirect_uris(client.redirect_uris)
