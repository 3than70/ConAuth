"""Client ID Metadata Document fetch and validation."""

from __future__ import annotations

import ipaddress
import json
import socket
from datetime import timedelta
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from conauth.db import CimdCache, OAuthClient, utcnow
from conauth.oauth.helpers import parse_redirect_uris, redirect_uri_allowed
from conauth.settings import Settings

MAX_CIMD_BYTES = 64 * 1024
CACHE_TTL = timedelta(minutes=10)


class CimdError(ValueError):
    pass


def is_cimd_client_id(client_id: str) -> bool:
    return client_id.startswith("https://") or client_id.startswith("http://")


def validate_client_id_url(client_id: str, settings: Settings) -> None:
    parsed = urlparse(client_id)
    if parsed.scheme == "https":
        pass
    elif parsed.scheme == "http" and settings.cimd_allow_http:
        pass
    else:
        raise CimdError("CIMD client_id must be an HTTPS URL")
    if not parsed.path or parsed.path == "/":
        raise CimdError("CIMD client_id must contain a path")
    if parsed.fragment or parsed.username or parsed.password:
        raise CimdError("CIMD client_id must not contain credentials or a fragment")
    if any(part in {".", ".."} for part in parsed.path.split("/")):
        raise CimdError("CIMD client_id must not contain dot path segments")
    if not settings.cimd_allow_private:
        _reject_private_host(parsed.hostname or "")


def _reject_private_host(hostname: str) -> None:
    if not hostname:
        raise CimdError("CIMD client_id is missing a host")
    lowered = hostname.lower()
    if lowered in {"localhost", "127.0.0.1", "::1"}:
        raise CimdError("CIMD client_id must not target localhost")
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise CimdError(f"unable to resolve CIMD host: {hostname}") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise CimdError("CIMD client_id resolved to a non-public address")


def _parse_document(client_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    if payload.get("client_id") != client_id:
        raise CimdError("CIMD client_id does not match document URL")
    redirect_uris = payload.get("redirect_uris")
    if not isinstance(redirect_uris, list) or not redirect_uris:
        raise CimdError("CIMD document must include redirect_uris")
    for uri in redirect_uris:
        if not isinstance(uri, str) or not redirect_uri_allowed(uri):
            raise CimdError(f"CIMD redirect_uri is not allowed: {uri}")
    method = payload.get("token_endpoint_auth_method") or "none"
    if method not in {"none", "private_key_jwt"}:
        raise CimdError("CIMD clients cannot use shared-secret authentication")
    if payload.get("client_secret"):
        raise CimdError("CIMD documents must not include client_secret")
    return {
        "client_id": client_id,
        "client_name": str(payload.get("client_name") or urlparse(client_id).hostname or "CIMD client"),
        "redirect_uris": [str(uri) for uri in redirect_uris],
        "token_endpoint_auth_method": "none",
        "grant_types": payload.get("grant_types") or ["authorization_code", "refresh_token"],
    }


async def fetch_cimd(client_id: str, settings: Settings) -> dict[str, Any]:
    validate_client_id_url(client_id, settings)
    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
        response = await client.get(client_id, headers={"Accept": "application/json"})
    if response.status_code != 200:
        raise CimdError(f"CIMD fetch failed with HTTP {response.status_code}")
    if len(response.content) > MAX_CIMD_BYTES:
        raise CimdError("CIMD document is too large")
    try:
        payload = response.json()
    except json.JSONDecodeError as exc:
        raise CimdError("CIMD document is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise CimdError("CIMD document must be a JSON object")
    return _parse_document(client_id, payload)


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
    client.token_endpoint_auth_method = "none"
    client.grant_types = json.dumps(document.get("grant_types") or ["authorization_code"])
    client.registration_type = "cimd"
    client.client_secret_hash = None
    session.merge(client)
    session.flush()
    return client


def redirect_registered(client: OAuthClient, redirect_uri: str) -> bool:
    return redirect_uri in parse_redirect_uris(client.redirect_uris)
