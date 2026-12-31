"""Shared OAuth helpers: resources, redirects, scopes, client auth."""

from __future__ import annotations

import ipaddress
import json
from datetime import timedelta
from typing import Any
from urllib.parse import urlparse

from fastapi import Request
from sqlalchemy.orm import Session

from conauth.crypto import hash_token, verify_secret
from conauth.db import AccessToken, OAuthClient, utcnow
from conauth.settings import Settings

DEFAULT_SCOPES = ["mcp:tools", "offline_access"]
ALLOWED_SCOPES = set(DEFAULT_SCOPES)
SUPPORTED_GRANT_TYPES = ("authorization_code", "refresh_token")
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
MULTI_PART_SUFFIXES = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "com.br",
    "co.nz",
    "com.cn",
    "co.in",
    "com.sg",
}


def issuer(settings: Settings) -> str:
    return settings.public_url


def resource_url(settings: Settings, server_id: str | None = None) -> str:
    if server_id:
        return f"{settings.public_url}/mcp/{server_id}"
    return settings.public_url


def resource_metadata_url(settings: Settings, server_id: str | None = None) -> str:
    if server_id:
        return f"{settings.public_url}/.well-known/oauth-protected-resource/mcp/{server_id}"
    return f"{settings.public_url}/.well-known/oauth-protected-resource"


def normalize_resource(value: str) -> str:
    return value.rstrip("/")


def bound_mcp_resource(resource: str, settings: Settings, server_ids: set[str]) -> str | None:
    normalized = normalize_resource(resource)
    prefix = f"{normalize_resource(settings.public_url)}/mcp/"
    if not normalized.startswith(prefix):
        return None
    server_id = normalized[len(prefix) :]
    if not server_id or "/" in server_id or server_id not in server_ids:
        return None
    return normalized


def resource_matches(token_resource: str, expected: str, settings: Settings) -> bool:
    del settings
    return normalize_resource(token_resource) == normalize_resource(expected)


def parse_redirect_uris(raw: str) -> list[str]:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if isinstance(data, list):
        return [str(item) for item in data]
    return []


def parse_grant_types(raw: str) -> list[str]:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if isinstance(data, list):
        return [str(item) for item in data]
    return []


def normalize_grant_types(raw: Any, *, ignore_unsupported: bool = False) -> list[str] | None:
    if raw is None:
        return list(SUPPORTED_GRANT_TYPES)
    if not isinstance(raw, list) or not raw:
        return None
    grants = [str(item) for item in raw]
    if ignore_unsupported:
        grants = [item for item in grants if item in SUPPORTED_GRANT_TYPES]
    if any(item not in SUPPORTED_GRANT_TYPES for item in grants):
        return None
    if "authorization_code" not in grants:
        return None
    return list(dict.fromkeys(grants))


def redirect_uri_allowed(uri: str) -> bool:
    if not uri or uri != uri.strip() or "\\" in uri or any(ch.isspace() for ch in uri):
        return False
    parsed = urlparse(uri)
    if parsed.fragment or parsed.username or parsed.password:
        return False
    if parsed.scheme not in {"https", "http"}:
        return False
    host = parsed.hostname or ""
    raw_host = parsed.netloc.rsplit("@", 1)[-1]
    if raw_host.startswith("["):
        raw_host = raw_host[1:].split("]", 1)[0]
    else:
        raw_host = raw_host.split(":", 1)[0]
    if not host or raw_host != raw_host.lower():
        return False
    if parsed.scheme == "https" and parsed.port == 443:
        return False
    if parsed.scheme == "http" and parsed.port == 80:
        return False
    path = parsed.path or ""
    if any(part in {".", ".."} for part in path.split("/")):
        return False
    if parsed.scheme == "https":
        return True
    return host in LOOPBACK_HOSTS


def registrable_domain(host: str) -> str:
    value = (host or "").lower().rstrip(".")
    if not value:
        return ""
    if value in LOOPBACK_HOSTS:
        return value
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    parts = [part for part in value.split(".") if part]
    if len(parts) < 2:
        return value
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def redirect_registrable_domain(uri: str) -> str:
    return registrable_domain(urlparse(uri).hostname or "")


def normalize_scope(scope: str | None) -> str:
    if not scope:
        return "mcp:tools"
    requested = [part for part in scope.split() if part]
    kept = [part for part in requested if part in ALLOWED_SCOPES]
    if "mcp:tools" not in kept:
        kept.insert(0, "mcp:tools")
    return " ".join(dict.fromkeys(kept))


def www_authenticate(settings: Settings, server_id: str | None = None) -> str:
    metadata = resource_metadata_url(settings, server_id)
    return f'Bearer realm="conauth", resource_metadata="{metadata}", scope="mcp:tools"'


def extract_bearer(request: Request) -> str | None:
    header = request.headers.get("authorization") or request.headers.get("Authorization")
    if not header:
        return None
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None
    return token.strip()


def lookup_access_token(session: Session, token: str) -> AccessToken | None:
    row = session.get(AccessToken, hash_token(token))
    if row is None:
        return None
    if row.revoked_at is not None:
        return None
    expires = row.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=utcnow().tzinfo)
    if expires <= utcnow():
        return None
    return row


def authenticate_client(
    session: Session,
    client_id: str,
    client_secret: str | None,
) -> OAuthClient | None:
    client = session.get(OAuthClient, client_id)
    if client is None or client.revoked_at is not None:
        return None
    method = client.token_endpoint_auth_method
    if method == "none":
        return client
    if not client_secret or not client.client_secret_hash:
        return None
    if not verify_secret(client_secret, client.client_secret_hash):
        return None
    return client


def client_public_dict(client: OAuthClient) -> dict[str, Any]:
    return {
        "client_id": client.client_id,
        "client_name": client.client_name,
        "redirect_uris": parse_redirect_uris(client.redirect_uris),
        "token_endpoint_auth_method": client.token_endpoint_auth_method,
        "registration_type": client.registration_type,
        "created_at": client.created_at.isoformat() if client.created_at else None,
        "revoked": client.revoked_at is not None,
    }


def expiry(seconds: int):
    return utcnow() + timedelta(seconds=seconds)


def issues_refresh_token(client: OAuthClient, scope: str) -> bool:
    """Issue one when the client asks for offline_access or declares the refresh_token grant.

    MCP lets a client signal refresh support through grant_types alone, and tells resource
    servers not to list offline_access. ChatGPT requests only the listed scopes.
    """
    if not client_allows_grant(client, "refresh_token"):
        return False
    return "offline_access" in scope.split() or "refresh_token" in parse_grant_types(client.grant_types)


def client_allows_grant(client: OAuthClient, grant_type: str) -> bool:
    grants = parse_grant_types(client.grant_types)
    # Empty means the client did not declare any.
    if not grants:
        grants = list(SUPPORTED_GRANT_TYPES)
    return grant_type in grants
