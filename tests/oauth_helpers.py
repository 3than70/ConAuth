from __future__ import annotations

import base64
import hashlib
import secrets
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient

ORIGIN = {"Origin": "http://testserver"}


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def csrf_token(client: TestClient) -> str:
    if not client.cookies.get("conauth_csrf"):
        client.get("/admin")
    token = client.cookies.get("conauth_csrf")
    assert token
    return token


def register_client(client: TestClient, redirect_uri: str = "http://127.0.0.1:9876/callback") -> dict:
    response = client.post(
        "/register",
        json={
            "client_name": "pytest-client",
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def login_admin(client: TestClient, next_path: str = "/admin") -> None:
    token = csrf_token(client)
    response = client.post(
        "/login",
        data={"password": "test-admin-password", "next": next_path, "csrf_token": token},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text


def authorize_code(
    client: TestClient,
    client_id: str,
    redirect_uri: str,
    challenge: str,
    resource: str = "http://testserver/mcp/demo",
    scope: str = "mcp:tools offline_access",
) -> str:
    login_admin(client)
    consent = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": "xyz",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": scope,
            "resource": resource,
        },
    )
    assert consent.status_code == 200
    assert "Approve" in consent.text
    assert "Unverified client" in consent.text
    token = csrf_token(client)
    approved = client.post(
        "/authorize",
        data={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": "xyz",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": scope,
            "resource": resource,
            "decision": "approve",
            "csrf_token": token,
        },
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert approved.status_code == 303, approved.text
    location = approved.headers["location"]
    parsed = urlparse(location)
    query = parse_qs(parsed.query)
    assert query["state"] == ["xyz"]
    return query["code"][0]
