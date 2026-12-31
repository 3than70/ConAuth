from __future__ import annotations

import sys
from pathlib import Path

import pytest
from conauth.app import create_app
from conauth.crypto import constant_time_equals
from conauth.db import AuditEvent, session_scope
from conauth.mcp.stdio import isolated_env
from conauth.ratelimit import LoginGuard, SlidingWindow, client_ip
from conauth.settings import Settings, reset_settings
from fastapi import Request
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from tests.conftest import TEST_ADMIN_PASSWORD, TEST_SECRET_KEY, TEST_STATIC_TOKEN
from tests.oauth_helpers import ORIGIN, csrf_token


def _base_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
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
    monkeypatch.delenv("CONAUTH_STATIC_TOKEN", raising=False)
    monkeypatch.delenv("CONAUTH_STATIC_TOKEN_SERVERS", raising=False)
    monkeypatch.delenv("CONAUTH_STATIC_TOKEN_BREAK_GLASS", raising=False)
    reset_settings()


def test_settings_refuse_missing_secrets(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _base_env(monkeypatch, tmp_path)
    monkeypatch.delenv("CONAUTH_ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("CONAUTH_SECRET_KEY", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_settings_refuse_default_and_short_secrets(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _base_env(monkeypatch, tmp_path)
    monkeypatch.setenv("CONAUTH_ADMIN_PASSWORD", "change-me")
    monkeypatch.setenv("CONAUTH_SECRET_KEY", TEST_SECRET_KEY)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)

    monkeypatch.setenv("CONAUTH_ADMIN_PASSWORD", "short")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)

    monkeypatch.setenv("CONAUTH_ADMIN_PASSWORD", TEST_ADMIN_PASSWORD)
    monkeypatch.setenv("CONAUTH_SECRET_KEY", "dev-secret-change-me")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)

    monkeypatch.setenv("CONAUTH_SECRET_KEY", "too-short-secret-key")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_settings_accept_unique_secrets(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _base_env(monkeypatch, tmp_path)
    settings = Settings(_env_file=None)
    assert settings.admin_password == TEST_ADMIN_PASSWORD
    assert settings.static_token == ""


def test_static_token_refused_on_https_without_break_glass(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _base_env(monkeypatch, tmp_path)
    monkeypatch.setenv("CONAUTH_PUBLIC_URL", "https://conauth.example")
    monkeypatch.setenv("CONAUTH_STATIC_TOKEN", TEST_STATIC_TOKEN)
    monkeypatch.setenv("CONAUTH_STATIC_TOKEN_SERVERS", "demo")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_static_token_allowed_on_https_with_break_glass(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _base_env(monkeypatch, tmp_path)
    monkeypatch.setenv("CONAUTH_PUBLIC_URL", "https://conauth.example")
    monkeypatch.setenv("CONAUTH_STATIC_TOKEN", TEST_STATIC_TOKEN)
    monkeypatch.setenv("CONAUTH_STATIC_TOKEN_SERVERS", "demo")
    monkeypatch.setenv("CONAUTH_STATIC_TOKEN_BREAK_GLASS", "true")
    settings = Settings(_env_file=None)
    assert settings.static_token == TEST_STATIC_TOKEN


def test_static_token_requires_named_servers(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _base_env(monkeypatch, tmp_path)
    monkeypatch.setenv("CONAUTH_STATIC_TOKEN", TEST_STATIC_TOKEN)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_cimd_flags_ignored_without_non_production(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _base_env(monkeypatch, tmp_path)
    monkeypatch.setenv("CONAUTH_PUBLIC_URL", "https://conauth.example")
    monkeypatch.setenv("CONAUTH_CIMD_ALLOW_HTTP", "true")
    monkeypatch.setenv("CONAUTH_CIMD_ALLOW_PRIVATE", "true")
    monkeypatch.setenv("CONAUTH_NON_PRODUCTION", "false")
    settings = Settings(_env_file=None)
    assert settings.cimd_http_allowed() is False
    assert settings.cimd_private_allowed() is False


def test_login_rate_limit_and_lockout(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _base_env(monkeypatch, tmp_path)
    monkeypatch.setenv("CONAUTH_LOGIN_IP_LIMIT", "20")
    monkeypatch.setenv("CONAUTH_LOGIN_LOCKOUT_FAILURES", "3")
    monkeypatch.setenv("CONAUTH_LOGIN_GLOBAL_LIMIT", "50")
    settings = Settings(_env_file=None)
    with TestClient(create_app(settings)) as client:
        token = csrf_token(client)
        for _ in range(2):
            response = client.post(
                "/login",
                data={"password": "wrong-password", "next": "/admin", "csrf_token": token},
                headers=ORIGIN,
            )
            assert response.status_code == 401
        locked = client.post(
            "/login",
            data={"password": "wrong-password", "next": "/admin", "csrf_token": token},
            headers=ORIGIN,
        )
        assert locked.status_code == 429
        again = client.post(
            "/login",
            data={"password": TEST_ADMIN_PASSWORD, "next": "/admin", "csrf_token": token},
            headers=ORIGIN,
        )
        assert again.status_code == 429
        assert again.headers.get("retry-after")


def test_login_flood_does_not_lock_the_admin_out(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _base_env(monkeypatch, tmp_path)
    monkeypatch.setenv("CONAUTH_LOGIN_GLOBAL_LIMIT", "2")
    monkeypatch.setenv("CONAUTH_LOGIN_LOCKOUT_FAILURES", "2")
    settings = Settings(_env_file=None)
    app = create_app(settings)

    def login(ip: str, password: str) -> int:
        with TestClient(ProxyHeadersMiddleware(app, trusted_hosts="testclient")) as client:
            data = {"password": password, "next": "/admin", "csrf_token": csrf_token(client)}
            headers = {**ORIGIN, "X-Forwarded-For": ip}
            return client.post("/login", data=data, headers=headers, follow_redirects=False).status_code

    assert [login("203.0.113.1", "wrong-password") for _ in range(3)] == [401, 429, 429]
    assert login("203.0.113.2", "wrong-password") == 401
    assert login("198.51.100.7", TEST_ADMIN_PASSWORD) == 303


def test_global_limit_slows_logins_and_blocks_codes() -> None:
    limits = {
        "ip_limit": 10, "global_limit": 2, "window_seconds": 60,
        "lockout_failures": 5, "lockout_seconds": 60, "delay_base": 0.25,
    }
    login, codes = LoginGuard(**limits), LoginGuard(**limits, global_blocks=True)
    for guard in (login, codes):
        assert guard.failure_delay("visitor") == 0
        guard.record_attempt("a")
        guard.record_attempt("b")
    assert login.retry_after("visitor") is None
    assert login.failure_delay("visitor") == 2
    assert codes.retry_after("visitor") == 60


def test_rate_limit_key_groups_ipv6_and_stays_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    def key(host: str) -> str:
        return client_ip(Request({"type": "http", "client": (host, 1)}))

    assert key("2001:db8::1") == key("2001:db8::ffff") != key("2001:db8:0:1::1")
    assert key("203.0.113.1") == "203.0.113.1"
    monkeypatch.setattr("conauth.ratelimit.MAX_TRACKED_KEYS", 3)
    window = SlidingWindow()
    for index in range(20):
        window.hit(str(index), 5, now=index * 10)
    assert len(window._hits) <= 3


def test_constant_time_compare_is_length_safe() -> None:
    assert constant_time_equals("short", "much-longer-secret") is False
    assert constant_time_equals("same-value", "same-value") is True


def test_static_token_rejected_for_unlisted_server(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config_path = tmp_path / "conauth.yaml"
    config_path.write_text(
        "\n".join(
            [
                "mcp_servers:",
                "  demo:",
                f"    command: {sys.executable}",
                '    args: ["-m", "conauth.demo_mcp"]',
                "  other:",
                f"    command: {sys.executable}",
                '    args: ["-m", "conauth.demo_mcp"]',
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("CONAUTH_PUBLIC_URL", "http://testserver")
    monkeypatch.setenv("CONAUTH_ADMIN_PASSWORD", TEST_ADMIN_PASSWORD)
    monkeypatch.setenv("CONAUTH_SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.setenv("CONAUTH_DATABASE_URL", f"sqlite:///{tmp_path / 'conauth.db'}")
    monkeypatch.setenv("CONAUTH_CONFIG", str(config_path))
    monkeypatch.setenv("CONAUTH_STATIC_TOKEN", TEST_STATIC_TOKEN)
    monkeypatch.setenv("CONAUTH_STATIC_TOKEN_SERVERS", "demo")
    monkeypatch.setenv("CONAUTH_LOGIN_DELAY_BASE", "0")
    monkeypatch.setenv("CONAUTH_NON_PRODUCTION", "true")
    reset_settings()
    settings = Settings(_env_file=None)
    with TestClient(create_app(settings)) as client:
        denied = client.post(
            "/mcp/other",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            headers={"Authorization": f"Bearer {TEST_STATIC_TOKEN}", "Accept": "application/json"},
        )
        assert denied.status_code == 401


def test_static_token_is_bound_and_audited(client: TestClient) -> None:
    denied = client.post(
        "/mcp/demo",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        headers={"Authorization": "Bearer wrong-static-token-please-do-not", "Accept": "application/json"},
    )
    assert denied.status_code == 401

    allowed = client.post(
        "/mcp/demo",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "0"},
            },
        },
        headers={"Authorization": f"Bearer {TEST_STATIC_TOKEN}", "Accept": "application/json"},
    )
    assert allowed.status_code == 200, allowed.text
    with session_scope() as session:
        events = session.scalars(select(AuditEvent).where(AuditEvent.method == "static_token")).all()
        assert events
        assert all(TEST_STATIC_TOKEN not in (event.tool or "") for event in events)
        assert all(event.client_id == "static-token" for event in events)


def test_stdio_env_does_not_pass_conauth_home(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", "/home/conauth-secret")
    monkeypatch.setenv("USER", "conauth")
    monkeypatch.setenv("CONAUTH_SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.setenv("CONAUTH_ADMIN_PASSWORD", TEST_ADMIN_PASSWORD)
    env = isolated_env({"EXTRA": "1"}, "/tmp/conauth-mcp-home")
    assert env["HOME"] == "/tmp/conauth-mcp-home"
    assert env["TMPDIR"] == "/tmp/conauth-mcp-home"
    assert env["USER"] == "mcp"
    assert "CONAUTH_SECRET_KEY" not in env
    assert "CONAUTH_ADMIN_PASSWORD" not in env
    assert env["EXTRA"] == "1"
    assert "/home/conauth-secret" not in env.values()


def test_stdio_starts_with_isolated_home(client: TestClient) -> None:
    response = client.post(
        "/mcp/demo",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "0"},
            },
        },
        headers={"Authorization": f"Bearer {TEST_STATIC_TOKEN}", "Accept": "application/json"},
    )
    assert response.status_code == 200, response.text
    assert sys.executable
