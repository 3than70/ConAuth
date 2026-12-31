"""Clients that nobody approved cannot use up ConAuth, and revoked clients stay out."""

from __future__ import annotations

import asyncio
import socket
import time
from datetime import timedelta

import pytest
from conauth.app import create_app
from conauth.db import CimdCache, OAuthClient, session_scope, utcnow
from conauth.oauth import cimd
from conauth.oauth.routes import expire_unused_clients
from conauth.settings import Settings
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from tests.oauth_helpers import ORIGIN, authorize_code, csrf_token, login_admin, pkce_pair, register_client

CLIENT_ID = "https://client.example/metadata.json"
REDIRECT_URI = "https://client.example/callback"
RESOURCE = "http://testserver/mcp/demo"


@pytest.fixture
def fetches(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    seen: list[str] = []

    async def fetch(client_id: str, settings: Settings) -> dict:
        seen.append(client_id)
        document = {"client_id": client_id, "client_name": "Example", "redirect_uris": [REDIRECT_URI]}
        return cimd._parse_document(client_id, {**document, "grant_types": ["authorization_code", "refresh_token"]})

    monkeypatch.setattr(cimd, "fetch_cimd", fetch)
    return seen


def _count(model) -> int:
    with session_scope() as session:
        return session.scalar(select(func.count()).select_from(model))


def _authorize(client: TestClient, client_id: str = CLIENT_ID):
    params = {
        "response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT_URI, "resource": RESOURCE,
        "code_challenge": pkce_pair()[1], "code_challenge_method": "S256",
    }
    return client.get("/authorize", params=params)


def _exchange(client: TestClient, code: str, verifier: str, client_id: str = CLIENT_ID):
    data = {
        "grant_type": "authorization_code", "code": code, "code_verifier": verifier,
        "client_id": client_id, "redirect_uri": REDIRECT_URI,
    }
    return client.post("/token", data=data)


def _refresh(client: TestClient, token: str, client_id: str = CLIENT_ID):
    data = {"grant_type": "refresh_token", "refresh_token": token, "client_id": client_id}
    return client.post("/token", data=data)


def _revoke(client: TestClient, client_id: str = CLIENT_ID) -> None:
    data = {"client_id": client_id, "csrf_token": csrf_token(client)}
    assert client.post("/admin/clients/revoke", data=data, headers=ORIGIN).status_code == 200


def test_anonymous_requests_never_fetch_or_store_a_client(client: TestClient, fetches: list[str]) -> None:
    page = _authorize(client)
    assert page.status_code == 200
    assert 'name="password"' in page.text
    verifier, _challenge = pkce_pair()
    assert _exchange(client, "code", verifier).status_code == 401
    assert _refresh(client, "token").status_code == 401
    assert fetches == []
    assert _count(OAuthClient) == _count(CimdCache) == 0


def test_client_is_stored_on_approval_only(client: TestClient, fetches: list[str]) -> None:
    login_admin(client)
    assert "Example" in _authorize(client).text
    assert _count(OAuthClient) == 0
    verifier, challenge = pkce_pair()
    code = authorize_code(client, CLIENT_ID, REDIRECT_URI, challenge)
    assert _count(OAuthClient) == 1
    tokens = _exchange(client, code, verifier).json()
    # Refreshing does not depend on the client's website.
    with session_scope() as session:
        session.get(CimdCache, CLIENT_ID).expires_at = utcnow() - timedelta(minutes=1)
    assert _refresh(client, tokens["refresh_token"]).status_code == 200
    assert fetches == [CLIENT_ID]


def test_revoked_client_needs_a_new_approval(client: TestClient, fetches: list[str]) -> None:
    verifier, challenge = pkce_pair()
    tokens = _exchange(client, authorize_code(client, CLIENT_ID, REDIRECT_URI, challenge), verifier).json()
    pending = authorize_code(client, CLIENT_ID, REDIRECT_URI, challenge)
    _revoke(client)
    assert _exchange(client, pending, verifier).status_code == 401
    assert _refresh(client, tokens["refresh_token"]).status_code == 401
    assert "/admin/clients/revoke" not in client.get("/admin").text

    renewed = _exchange(client, authorize_code(client, CLIENT_ID, REDIRECT_URI, challenge), verifier)
    assert renewed.status_code == 200
    # A code issued before the revocation stays unusable after the new approval.
    assert _exchange(client, pending, verifier).status_code == 400
    admin = client.get("/admin").text
    assert "/admin/clients/revoke" in admin
    assert ">revoked<" not in admin


def test_registration_flood_keeps_approved_and_new_clients(settings: Settings) -> None:
    settings.dcr_max_clients = 3
    settings.dcr_ip_limit = 100
    with TestClient(create_app(settings)) as client:
        approved = register_client(client)["client_id"]
        _verifier, challenge = pkce_pair()
        authorize_code(client, approved, "http://127.0.0.1:9876/callback", challenge)
        registered = [register_client(client)["client_id"] for _ in range(10)]
        with session_scope() as session:
            kept = set(session.scalars(select(OAuthClient.client_id)))
        assert kept == {approved, *registered[-3:]}


def test_approved_client_lives_as_long_as_its_refresh_token(client: TestClient, settings: Settings) -> None:
    approved, unapproved = (register_client(client)["client_id"] for _ in range(2))

    def age(days: int) -> OAuthClient:
        with session_scope() as session:
            for client_id in (approved, unapproved):
                row = session.get(OAuthClient, client_id)
                if row is not None:
                    row.created_at = utcnow() - timedelta(days=days)
            session.get(OAuthClient, approved).last_used_at = utcnow() - timedelta(days=days)
        expire_unused_clients(settings)
        with session_scope() as session:
            return session.get(OAuthClient, approved)

    assert age(29).revoked_at is None
    with session_scope() as session:
        assert session.get(OAuthClient, unapproved) is None
    assert age(31).revoked_at is not None


async def test_slow_dns_does_not_block_other_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cimd, "DNS_TIMEOUT", 0.1)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_args, **_kwargs: time.sleep(0.5))
    longest = 0.0

    async def heartbeat() -> None:
        nonlocal longest
        while True:
            started = time.perf_counter()
            await asyncio.sleep(0.01)
            longest = max(longest, time.perf_counter() - started)

    beat = asyncio.create_task(heartbeat())
    with pytest.raises(cimd.CimdError, match="unable to resolve"):
        await cimd.resolve_public_addresses("slow.example")
    beat.cancel()
    assert longest < 0.3
