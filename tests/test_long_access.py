"""Long-lived access is visible, limited in time, and can be ended."""

from __future__ import annotations

from datetime import timedelta

from conauth.app import create_app
from conauth.db import AccessToken, RefreshToken, session_scope, utcnow
from conauth.settings import Settings
from fastapi.testclient import TestClient
from sqlalchemy import select

from tests.oauth_helpers import ORIGIN, authorize_code, csrf_token, login_admin, pkce_pair, register_client
from tests.test_chatgpt import refresh

REDIRECT_URI = "http://127.0.0.1:9876/callback"


def _connect(client: TestClient) -> tuple[str, dict]:
    client_id = register_client(client)["client_id"]
    verifier, challenge = pkce_pair()
    data = {
        "grant_type": "authorization_code", "code_verifier": verifier, "client_id": client_id,
        "code": authorize_code(client, client_id, REDIRECT_URI, challenge), "redirect_uri": REDIRECT_URI,
    }
    response = client.post("/token", data=data)
    assert response.status_code == 200, response.text
    return client_id, response.json()


def _sessions_section(client: TestClient) -> str:
    page = client.get("/admin").text
    return page[page.index("Active sessions") : page.index("Audit log")]


def test_client_that_can_only_refresh_is_listed_and_revocable(client: TestClient) -> None:
    client_id, tokens = _connect(client)
    assert _sessions_section(client).count(client_id) == 1
    with session_scope() as session:
        for row in session.scalars(select(AccessToken)):
            row.expires_at = utcnow() - timedelta(minutes=1)
        refresh_hash = session.scalar(select(RefreshToken.token_hash))
    assert _sessions_section(client).count(client_id) == 1
    client.post(
        f"/admin/sessions/{refresh_hash}/revoke", data={"csrf_token": csrf_token(client)}, headers=ORIGIN
    )
    assert client_id not in _sessions_section(client)
    assert refresh(client, client_id, tokens["refresh_token"]).status_code == 400


def test_access_ends_at_the_maximum_age_even_when_used(client: TestClient, settings: Settings) -> None:
    client_id, tokens = _connect(client)

    def set_age(days: int) -> None:
        with session_scope() as session:
            first = session.scalars(select(RefreshToken).order_by(RefreshToken.created_at)).first()
            first.created_at = utcnow() - timedelta(days=days)

    set_age(80)
    second = refresh(client, client_id, tokens["refresh_token"])
    assert second.status_code == 200
    with session_scope() as session:
        latest = max(row.expires_at for row in session.scalars(select(RefreshToken)) if row.revoked_at is None)
    remaining = latest.replace(tzinfo=utcnow().tzinfo) - utcnow()
    assert timedelta(days=9) < remaining <= timedelta(days=10)
    set_age(91)
    assert refresh(client, client_id, second.json()["refresh_token"]).status_code == 400


def test_disconnect_everything(client: TestClient) -> None:
    client_id, tokens = _connect(client)
    other = dict(client.cookies)
    client.cookies.clear()
    login_admin(client)
    client.post("/admin/disconnect-all", headers=ORIGIN)
    assert client_id in _sessions_section(client)

    client.post("/admin/disconnect-all", data={"csrf_token": csrf_token(client)}, headers=ORIGIN)
    assert client_id not in _sessions_section(client)
    assert refresh(client, client_id, tokens["refresh_token"]).status_code == 400
    client.cookies.clear()
    client.cookies.update(other)
    assert "Sign out" not in client.get("/admin").text


def test_password_change_ends_admin_sessions(client: TestClient, settings: Settings) -> None:
    login_admin(client)
    cookie = client.cookies["conauth_admin"]
    settings.admin_password = "another-admin-password"
    with TestClient(create_app(settings), cookies={"conauth_admin": cookie}) as restarted:
        assert "Sign out" not in restarted.get("/admin").text
