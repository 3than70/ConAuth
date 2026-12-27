"""Shared OAuth helpers: resources, redirects, scopes, client auth."""

from __future__ import annotations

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


def resource_matches(token_resource: str, expected: str, settings: Settings) -> bool:
    token = normalize_resource(token_resource)
    expected_n = normalize_resource(expected)
    public = normalize_resource(settings.public_url)
    if token == expected_n:
        return True
    if token == public:
        return True
    if token == f"{public}/mcp":
        return True
    return False


def parse_redirect_uris(raw: str) -> list[str]:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if isinstance(data, list):
        return [str(item) for item in data]
    return []


def redirect_uri_allowed(uri: str) -> bool:
    parsed = urlparse(uri)
    if parsed.fragment:
        return False
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https" and host:
        return True
    if parsed.scheme == "http" and host in {"localhost", "127.0.0.1", "::1"}:
        return True
    return False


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
