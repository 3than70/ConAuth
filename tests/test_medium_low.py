from __future__ import annotations

import json
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from conauth.config import ConfigError, load_config
from conauth.db import AuditEvent, McpSession, session_scope, utcnow
from conauth.oauth.cimd import CimdError, _parse_document
from conauth.oauth.helpers import redirect_uri_allowed
from conauth.oauth.pkce import pkce_format_valid
from conauth.settings import Settings, reset_settings
from conauth.web.csrf import safe_login_next
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select

from tests.conftest import TEST_ADMIN_PASSWORD, TEST_SECRET_KEY, TEST_STATIC_TOKEN
from tests.oauth_helpers import ORIGIN, authorize_code, csrf_token, login_admin, pkce_pair, register_client

MCP_HEADERS = {
    "Accept": "application/json",
    "Content-Type": "application/json",
}


def test_safe_login_next_rejects_open_redirects() -> None:
    assert safe_login_next("/admin") == "/admin"
    assert safe_login_next("/authorize?client_id=abc") == "/authorize?client_id=abc"
    assert safe_login_next("//evil.example") == "/admin"
    assert safe_login_next("/\\evil.example") == "/admin"
    assert safe_login_next("https://evil.example") == "/admin"
    assert safe_login_next("/health") == "/admin"


def test_pkce_and_redirect_hardening() -> None:
    _verifier, challenge = pkce_pair()
    assert pkce_format_valid(challenge)
    assert not pkce_format_valid("abc")
    assert redirect_uri_allowed("https://app.example/callback")
    assert redirect_uri_allowed("http://127.0.0.1:9876/callback")
    assert not redirect_uri_allowed("https://user:pass@app.example/callback")
    assert not redirect_uri_allowed("https://app.example\\callback")
    assert not redirect_uri_allowed("https://APP.example/callback")
    assert not redirect_uri_allowed("https://app.example:443/callback")
    assert not redirect_uri_allowed("https://app.example/../callback")
    assert not redirect_uri_allowed("https://\u0441laude.ai/callback")  # Cyrillic first letter


def test_login_csrf_and_next_from_authorize(client: TestClient) -> None:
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
    assert 'name="next" value="/authorize?' in page.text
    token = csrf_token(client)
    denied = client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": "/admin"},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert denied.status_code == 403
    bad_origin = client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": "/admin", "csrf_token": token},
        headers={"Origin": "https://evil.example"},
        follow_redirects=False,
    )
    assert bad_origin.status_code == 403
    nxt = "/authorize?" + "&".join(f"{key}={value}" for key, value in authorize_query.items())
    logged_in = client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": nxt, "csrf_token": token},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert logged_in.status_code == 303
    assert logged_in.headers["location"].startswith("/authorize?")
    open_redirect = client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": "//evil.example", "csrf_token": csrf_token(client)},
        headers=ORIGIN,
        follow_redirects=False,
    )
    assert open_redirect.status_code == 303
    assert open_redirect.headers["location"] == "/admin"


def test_login_accepts_chrome_opaque_origin(client: TestClient) -> None:
    token = csrf_token(client)
    chrome_headers = {"Origin": "null"}
    wrong = client.post(
        "/login",
        data={"password": "wrong-password", "next": "/admin", "csrf_token": token},
        headers=chrome_headers,
        follow_redirects=False,
    )
    assert wrong.status_code == 401
    assert "Invalid password" in wrong.text
    logged_in = client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": "/admin", "csrf_token": token},
        headers=chrome_headers,
        follow_redirects=False,
    )
    assert logged_in.status_code == 303
    dashboard = client.get("/admin")
    assert dashboard.status_code == 200
    assert "ConAuth admin" in dashboard.text
    registered = register_client(client)
    _verifier, challenge = pkce_pair()
    consent = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": registered["client_id"],
            "redirect_uri": "http://127.0.0.1:9876/callback",
            "state": "xyz",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": "mcp:tools",
            "resource": "http://testserver/mcp/demo",
        },
    )
    assert consent.status_code == 200
    approved = client.post(
        "/authorize",
        data={
            "response_type": "code",
            "client_id": registered["client_id"],
            "redirect_uri": "http://127.0.0.1:9876/callback",
            "state": "xyz",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": "mcp:tools",
            "resource": "http://testserver/mcp/demo",
            "decision": "approve",
            "csrf_token": csrf_token(client),
        },
        headers=chrome_headers,
        follow_redirects=False,
    )
    assert approved.status_code == 303
    assert "code=" in approved.headers["location"]
    logged_out = client.post(
        "/logout",
        data={"csrf_token": csrf_token(client)},
        headers=chrome_headers,
        follow_redirects=False,
    )
    assert logged_out.status_code == 303
    omitted = client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": "/admin", "csrf_token": csrf_token(client)},
        follow_redirects=False,
    )
    assert omitted.status_code == 303
    foreign = client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": "/admin", "csrf_token": csrf_token(client)},
        headers={"Origin": "https://evil.example"},
        follow_redirects=False,
    )
    assert foreign.status_code == 403
    cross_site = client.post(
        "/login",
        data={"password": TEST_ADMIN_PASSWORD, "next": "/admin", "csrf_token": csrf_token(client)},
        headers={"Origin": "null", "Sec-Fetch-Site": "cross-site"},
        follow_redirects=False,
    )
    assert cross_site.status_code == 403


def test_security_headers_and_anonymous_landing(client: TestClient) -> None:
    landing = client.get("/")
    assert landing.status_code == 200
    assert "/mcp/demo" not in landing.text
    assert "Sign in as admin" in landing.text
    assert landing.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in landing.headers["content-security-policy"]
    login_admin(client)
    signed_in = client.get("/")
    assert "/mcp/demo" in signed_in.text
    admin = client.get("/admin")
    assert admin.headers["x-frame-options"] == "DENY"


def test_logout_revokes_server_side_session(client: TestClient) -> None:
    login_admin(client)
    cookie = client.cookies.get("conauth_admin")
    assert cookie
    token = csrf_token(client)
    logged_out = client.post("/logout", data={"csrf_token": token}, headers=ORIGIN, follow_redirects=False)
    assert logged_out.status_code == 303
    client.cookies.set("conauth_admin", cookie)
    reused = client.get("/admin")
    assert "Admin password" in reused.text


def test_dcr_rejects_bad_redirects_and_grant_types(client: TestClient) -> None:
    userinfo = client.post(
        "/register",
        json={"redirect_uris": ["https://user:pass@app.example/callback"], "token_endpoint_auth_method": "none"},
    )
    assert userinfo.status_code == 400
    grants = client.post(
        "/register",
        json={
            "redirect_uris": ["http://127.0.0.1:9876/callback"],
            "token_endpoint_auth_method": "none",
            "grant_types": ["client_credentials"],
        },
    )
    assert grants.status_code == 400


def test_token_enforces_stored_grant_types(client: TestClient) -> None:
    registered = client.post(
        "/register",
        json={
            "redirect_uris": ["http://127.0.0.1:9876/callback"],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code"],
        },
    )
    assert registered.status_code == 201
    client_id = registered.json()["client_id"]
    verifier, challenge = pkce_pair()
    redirect_uri = "http://127.0.0.1:9876/callback"
    code = authorize_code(client, client_id, redirect_uri, challenge, scope="mcp:tools")
    token = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": client_id,
            "code_verifier": verifier,
            "resource": "http://testserver/mcp/demo",
        },
    )
    assert token.status_code == 200, token.text
    assert "refresh_token" not in token.json()
    refused = client.post(
        "/token",
        data={"grant_type": "refresh_token", "refresh_token": "anything", "client_id": client_id},
    )
    assert refused.status_code == 400
    assert refused.json()["error"] == "unauthorized_client"


def test_authorize_requires_resource_and_pkce_format(client: TestClient) -> None:
    registered = register_client(client)
    login_admin(client)
    _verifier, challenge = pkce_pair()
    missing = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": registered["client_id"],
            "redirect_uri": "http://127.0.0.1:9876/callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    assert missing.status_code == 400
    assert "resource is required" in missing.text
    origin_resource = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": registered["client_id"],
            "redirect_uri": "http://127.0.0.1:9876/callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": "http://testserver",
        },
    )
    assert origin_resource.status_code == 400
    bad_pkce = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": registered["client_id"],
            "redirect_uri": "http://127.0.0.1:9876/callback",
            "code_challenge": "short",
            "code_challenge_method": "S256",
            "resource": "http://testserver/mcp/demo",
        },
    )
    assert bad_pkce.status_code == 400


def test_code_reuse_revokes_issued_tokens(client: TestClient) -> None:
    registered = register_client(client)
    verifier, challenge = pkce_pair()
    redirect_uri = "http://127.0.0.1:9876/callback"
    code = authorize_code(client, registered["client_id"], redirect_uri, challenge)
    token = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": registered["client_id"],
            "code_verifier": verifier,
            "resource": "http://testserver/mcp/demo",
        },
    )
    assert token.status_code == 200
    access = token.json()["access_token"]
    reused = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": registered["client_id"],
            "code_verifier": verifier,
            "resource": "http://testserver/mcp/demo",
        },
    )
    assert reused.status_code == 400
    denied = client.post(
        "/mcp/demo",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        headers={"Authorization": f"Bearer {access}", "Accept": "application/json"},
    )
    assert denied.status_code == 401


def test_access_token_revoke_kills_refresh_family(client: TestClient) -> None:
    registered = register_client(client)
    verifier, challenge = pkce_pair()
    redirect_uri = "http://127.0.0.1:9876/callback"
    code = authorize_code(client, registered["client_id"], redirect_uri, challenge)
    token = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": registered["client_id"],
            "code_verifier": verifier,
            "resource": "http://testserver/mcp/demo",
        },
    ).json()
    revoked = client.post("/revoke", data={"token": token["access_token"]})
    assert revoked.status_code == 200
    refreshed = client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": token["refresh_token"],
            "client_id": registered["client_id"],
        },
    )
    assert refreshed.status_code == 400


def test_mcp_session_is_bound_to_token(client: TestClient) -> None:
    registered = register_client(client)
    verifier, challenge = pkce_pair()
    redirect_uri = "http://127.0.0.1:9876/callback"
    code = authorize_code(client, registered["client_id"], redirect_uri, challenge)
    first = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": registered["client_id"],
            "code_verifier": verifier,
            "resource": "http://testserver/mcp/demo",
        },
    ).json()["access_token"]
    init = client.post(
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
        headers={**MCP_HEADERS, "Authorization": f"Bearer {first}"},
    )
    session_id = init.headers["mcp-session-id"]
    other_code = authorize_code(client, registered["client_id"], redirect_uri, challenge)
    second = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": other_code,
            "redirect_uri": redirect_uri,
            "client_id": registered["client_id"],
            "code_verifier": verifier,
            "resource": "http://testserver/mcp/demo",
        },
    )
    # The second authorize reused the same challenge; issue a fresh PKCE pair instead if needed.
    if second.status_code != 200:
        verifier, challenge = pkce_pair()
        other_code = authorize_code(client, registered["client_id"], redirect_uri, challenge)
        second = client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": other_code,
                "redirect_uri": redirect_uri,
                "client_id": registered["client_id"],
                "code_verifier": verifier,
                "resource": "http://testserver/mcp/demo",
            },
        )
    other = second.json()["access_token"]
    stolen = client.post(
        "/mcp/demo",
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        headers={
            **MCP_HEADERS,
            "Authorization": f"Bearer {other}",
            "Mcp-Session-Id": session_id,
        },
    )
    assert stolen.status_code == 404


def test_mcp_idle_session_expires(client: TestClient, settings: Settings) -> None:
    settings.mcp_session_idle_seconds = 1
    init = client.post(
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
        headers={**MCP_HEADERS, "Authorization": f"Bearer {TEST_STATIC_TOKEN}"},
    )
    session_id = init.headers["mcp-session-id"]
    with session_scope() as session:
        row = session.get(McpSession, session_id)
        assert row is not None
        row.last_seen_at = utcnow() - timedelta(seconds=5)
    expired = client.post(
        "/mcp/demo",
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        headers={
            **MCP_HEADERS,
            "Authorization": f"Bearer {TEST_STATIC_TOKEN}",
            "Mcp-Session-Id": session_id,
        },
    )
    assert expired.status_code == 404


def test_mcp_rejects_unlisted_methods(client: TestClient) -> None:
    init = client.post(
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
        headers={**MCP_HEADERS, "Authorization": f"Bearer {TEST_STATIC_TOKEN}"},
    )
    session_id = init.headers["mcp-session-id"]
    denied = client.post(
        "/mcp/demo",
        json={"jsonrpc": "2.0", "id": 2, "method": "resources/list", "params": {}},
        headers={
            **MCP_HEADERS,
            "Authorization": f"Bearer {TEST_STATIC_TOKEN}",
            "Mcp-Session-Id": session_id,
        },
    )
    assert denied.status_code == 200
    assert denied.json()["error"]["code"] == -32601


def test_cimd_rejects_private_key_jwt() -> None:
    with pytest.raises(CimdError, match="private_key_jwt"):
        _parse_document(
            "https://client.example/client.json",
            {
                "client_id": "https://client.example/client.json",
                "redirect_uris": ["https://client.example/callback"],
                "token_endpoint_auth_method": "private_key_jwt",
            },
        )


def test_https_required_unless_non_production(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config_path = tmp_path / "conauth.yaml"
    config_path.write_text("mcp_servers: {}\n", encoding="utf-8")
    monkeypatch.setenv("CONAUTH_PUBLIC_URL", "http://localhost:8080")
    monkeypatch.setenv("CONAUTH_ADMIN_PASSWORD", TEST_ADMIN_PASSWORD)
    monkeypatch.setenv("CONAUTH_SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.setenv("CONAUTH_DATABASE_URL", f"sqlite:///{tmp_path / 'conauth.db'}")
    monkeypatch.setenv("CONAUTH_CONFIG", str(config_path))
    monkeypatch.setenv("CONAUTH_NON_PRODUCTION", "false")
    reset_settings()
    with pytest.raises(ValidationError):
        Settings(_env_file=None)
    monkeypatch.setenv("CONAUTH_NON_PRODUCTION", "true")
    settings = Settings(_env_file=None)
    assert settings.cookie_secure is False


def test_config_fails_on_missing_env_and_secret_expansion(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "conauth.yaml"
    path.write_text(
        "mcp_servers:\n  demo:\n    command: python3\n    env:\n      TOKEN: \"${MISSING_CONAUTH_TEST_VAR}\"\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("MISSING_CONAUTH_TEST_VAR", raising=False)
    with pytest.raises(ConfigError, match="Missing environment variable"):
        load_config(path)
    path.write_text(
        "mcp_servers:\n  demo:\n    command: python3\n    env:\n      TOKEN: \"${CONAUTH_SECRET_KEY}\"\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("CONAUTH_SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.delenv("CONAUTH_ALLOW_SECRET_EXPANSION", raising=False)
    with pytest.raises(ConfigError, match="Refusing to expand"):
        load_config(path)


def test_http_upstream_url_allowlist(tmp_path: Path) -> None:
    path = tmp_path / "conauth.yaml"
    path.write_text("mcp_servers:\n  remote:\n    url: http://192.168.1.10/mcp\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path)
    path.write_text("mcp_servers:\n  remote:\n    url: http://127.0.0.1:9000/mcp\n", encoding="utf-8")
    config = load_config(path)
    assert config.mcp_servers["remote"].url == "http://127.0.0.1:9000/mcp"


def test_auth_code_ttl_default_is_short(settings: Settings) -> None:
    assert settings.auth_code_ttl == 60


def test_consent_shows_unverified_domain(client: TestClient) -> None:
    registered = register_client(client)
    login_admin(client)
    _verifier, challenge = pkce_pair()
    page = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": registered["client_id"],
            "redirect_uri": "http://127.0.0.1:9876/callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": "http://testserver/mcp/demo",
        },
    )
    assert page.status_code == 200
    assert "Unverified client" in page.text
    assert "127.0.0.1" in page.text
    csp = page.headers["content-security-policy"]
    assert "form-action 'self' http://127.0.0.1:9876" in csp
    landing = client.get("/")
    assert "form-action 'self'" in landing.headers["content-security-policy"]
    assert "127.0.0.1:9876" not in landing.headers["content-security-policy"]


def test_consent_shows_the_full_redirect_host(client: TestClient) -> None:
    uri = "https://someone.github.io/callback"
    registered = register_client(client, uri)
    login_admin(client)
    params = {
        "response_type": "code", "client_id": registered["client_id"], "redirect_uri": uri,
        "code_challenge": pkce_pair()[1], "code_challenge_method": "S256", "resource": "http://testserver/mcp/demo",
    }
    page = client.get("/authorize", params=params).text
    assert "<code>someone.github.io</code>" in page


class _JwtCimd(BaseHTTPRequestHandler):
    document: dict = {}

    def do_GET(self) -> None:  # noqa: N802
        body = json.dumps(self.document).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def test_cimd_authorize_rejects_private_key_jwt(client: TestClient) -> None:
    server = HTTPServer(("127.0.0.1", 0), _JwtCimd)
    port = server.server_address[1]
    client_id = f"http://127.0.0.1:{port}/client.json"
    _JwtCimd.document = {
        "client_id": client_id,
        "redirect_uris": ["http://127.0.0.1:9876/callback"],
        "token_endpoint_auth_method": "private_key_jwt",
    }
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        login_admin(client)
        _verifier, challenge = pkce_pair()
        response = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": "http://127.0.0.1:9876/callback",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "resource": "http://testserver/mcp/demo",
            },
        )
        assert response.status_code == 400
        assert "private_key_jwt" in response.text
    finally:
        server.shutdown()
        server.server_close()


def test_tool_name_is_capped(client: TestClient) -> None:
    init = client.post(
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
        headers={**MCP_HEADERS, "Authorization": f"Bearer {TEST_STATIC_TOKEN}"},
    )
    session_id = init.headers["mcp-session-id"]
    long_name = "t" * 200
    client.post(
        "/mcp/demo",
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": long_name, "arguments": {}}},
        headers={
            **MCP_HEADERS,
            "Authorization": f"Bearer {TEST_STATIC_TOKEN}",
            "Mcp-Session-Id": session_id,
        },
    )
    with session_scope() as session:
        events = session.scalars(select(AuditEvent).where(AuditEvent.method == "tools/call")).all()
        assert events
        assert all(len(event.tool) <= 128 for event in events)


def test_database_url_rejects_published_password(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config_path = tmp_path / "conauth.yaml"
    config_path.write_text("mcp_servers: {}\n", encoding="utf-8")
    monkeypatch.setenv("CONAUTH_PUBLIC_URL", "http://localhost:8080")
    monkeypatch.setenv("CONAUTH_ADMIN_PASSWORD", TEST_ADMIN_PASSWORD)
    monkeypatch.setenv("CONAUTH_SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.setenv("CONAUTH_DATABASE_URL", "postgresql+psycopg://conauth:conauth@db:5432/conauth")
    monkeypatch.setenv("CONAUTH_CONFIG", str(config_path))
    monkeypatch.setenv("CONAUTH_NON_PRODUCTION", "true")
    reset_settings()
    with pytest.raises(ValidationError):
        Settings(_env_file=None)
