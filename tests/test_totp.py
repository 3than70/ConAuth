from __future__ import annotations

import re
import time
from pathlib import Path

import pytest
from conauth.app import create_app
from conauth.db import AdminTotp, AdminTotpRecovery, session_scope
from conauth.settings import Settings, reset_settings
from conauth.totp import decrypt_totp_secret, totp_code
from fastapi.testclient import TestClient
from sqlalchemy import select

from tests.conftest import TEST_ADMIN_PASSWORD, TEST_SECRET_KEY
from tests.oauth_helpers import ORIGIN, csrf_token, login_admin, pkce_pair, register_client

SECRET_RE = re.compile(r"<code>([A-Z2-7 ]{16,})</code>")
RECOVERY_RE = re.compile(r"<code>([A-F0-9]{5}-[A-F0-9]{5})</code>")


def _compact_secret(page: str) -> str:
    match = SECRET_RE.search(page)
    assert match, page
    return match.group(1).replace(" ", "")


def _enroll(client: TestClient) -> tuple[str, list[str]]:
    login_admin(client)
    started = client.post(
        "/admin/totp/start",
        data={"csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert started.status_code == 200, started.text
    assert "otpauth://totp/" in started.text
    assert "data:image/svg+xml" in started.text
    assert "QR code" in started.text
    secret = _compact_secret(started.text)
    confirmed = client.post(
        "/admin/totp/confirm",
        data={"csrf_token": csrf_token(client), "code": totp_code(secret)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert confirmed.status_code == 200, confirmed.text
    codes = RECOVERY_RE.findall(confirmed.text)
    assert len(codes) == 8
    return secret, codes


def _logout(client: TestClient) -> None:
    response = client.post(
        "/logout",
        data={"csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert response.status_code == 303


def test_totp_rfc6238_sha1_vector() -> None:
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert totp_code(secret, for_time=59, digits=8) == "94287082"
    assert totp_code(secret, for_time=59) == "287082"


def test_password_login_still_works_without_enrollment(client: TestClient) -> None:
    login_admin(client)
    dashboard = client.get("/admin")
    assert dashboard.status_code == 200
    assert "Enable two-factor authentication" in dashboard.text
    assert "ConAuth admin" in dashboard.text


def test_enrollment_requires_admin_and_csrf(client: TestClient) -> None:
    denied = client.post("/admin/totp/start", data={"csrf_token": "nope"}, headers=ORIGIN, follow_redirects=False)
    assert denied.status_code == 303
    login_admin(client)
    missing = client.post("/admin/totp/start", data={}, headers=ORIGIN, follow_redirects=False)
    assert missing.status_code == 303
    dashboard = client.get("/admin")
    assert "Enable two-factor authentication" in dashboard.text


def test_unconfirmed_enrollment_does_not_require_totp(client: TestClient) -> None:
    login_admin(client)
    started = client.post(
        "/admin/totp/start",
        data={"csrf_token": csrf_token(client)},
        headers=ORIGIN,
    )
    secret = _compact_secret(started.text)
    _logout(client)
    login_admin(client)
    dashboard = client.get("/admin")
    assert "Continue enrollment" in dashboard.text
    _logout(client)
    token = csrf_token(client)
    password_only = client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": "/admin", "csrf_token": token},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert password_only.status_code == 303
    assert password_only.headers["location"] == "/admin"
    assert secret


def test_enrollment_enables_totp_and_hides_plaintext_secret(client: TestClient) -> None:
    secret, codes = _enroll(client)
    dashboard = client.get("/admin")
    assert "Authenticator codes are required" in dashboard.text
    with session_scope() as session:
        row = session.get(AdminTotp, 1)
        assert row is not None
        assert row.enabled is True
        assert row.secret_encrypted
        assert secret not in row.secret_encrypted
        assert decrypt_totp_secret(TEST_SECRET_KEY, row.secret_encrypted) == secret
        stored = session.scalars(select(AdminTotpRecovery)).all()
        assert len(stored) == 8
        hashes = {item.code_hash for item in stored}
        for code in codes:
            assert code not in hashes
            assert code.replace("-", "") not in hashes


def test_password_alone_does_not_create_session_when_totp_enabled(client: TestClient) -> None:
    _enroll(client)
    _logout(client)
    token = csrf_token(client)
    response = client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": "/admin", "csrf_token": token},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/login/totp"
    assert client.cookies.get("conauth_admin") is None
    pending = client.get("/admin", follow_redirects=False)
    assert pending.status_code == 303
    assert pending.headers["location"] == "/login/totp"
    challenge = client.get("/login/totp")
    assert challenge.status_code == 200
    assert "Authentication code" in challenge.text


def test_valid_totp_completes_login(client: TestClient) -> None:
    secret, _codes = _enroll(client)
    _logout(client)
    client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": "/admin", "csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    bad = client.post(
        "/login/totp",
        data={"code": "000000", "csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert bad.status_code == 401
    assert "Invalid authentication code" in bad.text
    replay = client.post(
        "/login/totp",
        data={"code": totp_code(secret), "csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert replay.status_code == 401
    good = client.post(
        "/login/totp",
        data={"code": _codes[0], "csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert good.status_code == 303
    assert good.headers["location"] == "/admin"
    dashboard = client.get("/admin")
    assert dashboard.status_code == 200
    assert "ConAuth admin" in dashboard.text


def test_fresh_totp_code_completes_login(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    secret, _codes = _enroll(client)
    _logout(client)
    future = int(time.time()) + 60
    monkeypatch.setattr("conauth.totp.time.time", lambda: future)
    client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": "/admin", "csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    good = client.post(
        "/login/totp",
        data={"code": totp_code(secret, for_time=future), "csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert good.status_code == 303
    dashboard = client.get("/admin")
    assert dashboard.status_code == 200
    assert "ConAuth admin" in dashboard.text


def test_totp_login_requires_csrf_and_pending_cookie(client: TestClient) -> None:
    secret, _codes = _enroll(client)
    _logout(client)
    missing_pending = client.post(
        "/login/totp",
        data={"code": totp_code(secret), "csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert missing_pending.status_code == 303
    client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": "/admin", "csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    csrf_denied = client.post(
        "/login/totp",
        data={"code": totp_code(secret)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert csrf_denied.status_code == 403
    foreign = client.post(
        "/login/totp",
        data={"code": totp_code(secret), "csrf_token": csrf_token(client)},
        headers={"Origin": "https://evil.example"},
        follow_redirects=False,
    )
    assert foreign.status_code == 403


def test_recovery_code_works_once(client: TestClient) -> None:
    _secret, codes = _enroll(client)
    _logout(client)
    client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": "/admin", "csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    first = client.post(
        "/login/totp",
        data={"code": codes[0], "csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert first.status_code == 303
    _logout(client)
    client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": "/admin", "csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    reused = client.post(
        "/login/totp",
        data={"code": codes[0], "csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert reused.status_code == 401


def test_oauth_consent_login_requires_totp(client: TestClient) -> None:
    _secret, _codes = _enroll(client)
    _logout(client)
    registered = register_client(client)
    _verifier, challenge = pkce_pair()
    authorize_query = {
        "response_type": "code",
        "client_id": registered["client_id"],
        "redirect_uri": "http://127.0.0.1:9876/callback",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": "http://testserver/mcp/demo",
    }
    page = client.get("/authorize", params=authorize_query)
    assert page.status_code == 200
    assert "Admin password" in page.text
    nxt = "/authorize?" + "&".join(f"{key}={value}" for key, value in authorize_query.items())
    password = client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": nxt, "csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert password.status_code == 303
    assert password.headers["location"] == "/login/totp"
    blocked = client.get("/authorize", params=authorize_query, follow_redirects=False)
    assert blocked.status_code == 303
    finished = client.post(
        "/login/totp",
        data={"code": _codes[0], "csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert finished.status_code == 303
    assert finished.headers["location"].startswith("/authorize?")
    consent = client.get("/authorize", params=authorize_query)
    assert consent.status_code == 200
    assert "Approve" in consent.text


def test_totp_rate_limit_and_lockout(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config_path = tmp_path / "conauth.yaml"
    config_path.write_text(
        "mcp_servers:\n  demo:\n    command: python3\n    args: [\"-m\", \"conauth.demo_mcp\"]\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("CONAUTH_PUBLIC_URL", "http://testserver")
    monkeypatch.setenv("CONAUTH_ADMIN_PASSWORD", TEST_ADMIN_PASSWORD)
    monkeypatch.setenv("CONAUTH_SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.setenv("CONAUTH_DATABASE_URL", f"sqlite:///{tmp_path / 'conauth.db'}")
    monkeypatch.setenv("CONAUTH_CONFIG", str(config_path))
    monkeypatch.setenv("CONAUTH_LOGIN_DELAY_BASE", "0")
    monkeypatch.setenv("CONAUTH_NON_PRODUCTION", "true")
    monkeypatch.setenv("CONAUTH_LOGIN_IP_LIMIT", "20")
    monkeypatch.setenv("CONAUTH_LOGIN_LOCKOUT_FAILURES", "3")
    reset_settings()
    settings = Settings(_env_file=None)
    with TestClient(create_app(settings)) as client:
        secret, _codes = _enroll(client)
        _logout(client)
        client.post(
            "/login",
            data={"password": TEST_ADMIN_PASSWORD, "next": "/admin", "csrf_token": csrf_token(client)},
            headers=ORIGIN,
            follow_redirects=False,
        )
        token = csrf_token(client)
        for _ in range(2):
            response = client.post(
                "/login/totp",
                data={"code": "000000", "csrf_token": token},
                headers=ORIGIN,
            )
            assert response.status_code == 401
        locked = client.post(
            "/login/totp",
            data={"code": "000000", "csrf_token": token},
            headers=ORIGIN,
        )
        assert locked.status_code == 429
        again = client.post(
            "/login/totp",
            data={"code": totp_code(secret), "csrf_token": token},
            headers=ORIGIN,
        )
        assert again.status_code == 429
        assert again.headers.get("retry-after")


def test_disable_totp_restores_password_only_login(client: TestClient) -> None:
    secret, _codes = _enroll(client)
    disabled = client.post(
        "/admin/totp/disable",
        data={
            "csrf_token": csrf_token(client),
            "password": TEST_ADMIN_PASSWORD,
            "code": _codes[0],
        },
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert disabled.status_code == 303
    _logout(client)
    login_admin(client)
    dashboard = client.get("/admin")
    assert "Enable two-factor authentication" in dashboard.text
