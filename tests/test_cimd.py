from __future__ import annotations

import asyncio
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from conauth.oauth.cimd import (
    CimdError,
    _parse_document,
    fetch_cimd,
    is_global_unicast,
    reset_cimd_limiter,
    validate_client_id_url,
)
from conauth.settings import Settings
from fastapi.testclient import TestClient

from tests.oauth_helpers import authorize_code, login_admin, pkce_pair


class _CimdHandler(BaseHTTPRequestHandler):
    document: dict = {}
    content_type = "application/json"
    body_override: bytes | None = None

    def do_GET(self) -> None:  # noqa: N802
        if self.body_override is not None:
            body = self.body_override
        else:
            body = json.dumps(self.document).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", self.content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"


@pytest.mark.parametrize(
    "grant_types",
    [
        ["authorization_code", "refresh_token"],
        # Published by https://claude.ai/oauth/mcp-oauth-client-metadata
        ["authorization_code", "refresh_token", JWT_BEARER],
    ],
)
def test_cimd_authorization_flow(client: TestClient, grant_types: list[str]) -> None:
    server = HTTPServer(("127.0.0.1", 0), _CimdHandler)
    port = server.server_address[1]
    client_id = f"http://127.0.0.1:{port}/client.json"
    redirect_uri = "http://127.0.0.1:9876/callback"
    _CimdHandler.document = {
        "client_id": client_id,
        "client_name": "CIMD Test Client",
        "redirect_uris": [redirect_uri],
        "token_endpoint_auth_method": "none",
        "grant_types": grant_types,
    }
    _CimdHandler.content_type = "application/json"
    _CimdHandler.body_override = None
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        login_admin(client)
        verifier, challenge = pkce_pair()
        code = authorize_code(client, client_id, redirect_uri, challenge)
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
        assert token.json()["access_token"]
    finally:
        server.shutdown()
        server.server_close()


def test_cimd_stores_only_supported_grant_types() -> None:
    client_id = "https://client.example/metadata.json"
    document = {"client_id": client_id, "redirect_uris": ["https://client.example/callback"]}
    parsed = _parse_document(client_id, {**document, "grant_types": ["authorization_code", JWT_BEARER]})
    assert parsed["grant_types"] == ["authorization_code"]
    with pytest.raises(CimdError, match="grant_types"):
        _parse_document(client_id, {**document, "grant_types": ["refresh_token", JWT_BEARER]})


def test_cimd_rejects_non_json_content_type(client: TestClient) -> None:
    server = HTTPServer(("127.0.0.1", 0), _CimdHandler)
    port = server.server_address[1]
    client_id = f"http://127.0.0.1:{port}/client.json"
    _CimdHandler.document = {
        "client_id": client_id,
        "redirect_uris": ["http://127.0.0.1:9876/callback"],
    }
    _CimdHandler.content_type = "text/plain"
    _CimdHandler.body_override = None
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
        assert "JSON" in response.text
    finally:
        server.shutdown()
        server.server_close()
        _CimdHandler.content_type = "application/json"


def test_cimd_rejects_oversized_document(client: TestClient) -> None:
    server = HTTPServer(("127.0.0.1", 0), _CimdHandler)
    port = server.server_address[1]
    client_id = f"http://127.0.0.1:{port}/client.json"
    _CimdHandler.content_type = "application/json"
    _CimdHandler.body_override = b"{" + (b"a" * (65 * 1024)) + b"}"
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
        assert "too large" in response.text
    finally:
        server.shutdown()
        server.server_close()
        _CimdHandler.body_override = None


def test_cimd_does_not_fetch_until_authorize_params_are_well_formed(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    called = {"count": 0}

    async def boom(*_args, **_kwargs):
        called["count"] += 1
        raise AssertionError("CIMD fetch should not run")

    monkeypatch.setattr("conauth.oauth.cimd.fetch_cimd", boom)
    login_admin(client)
    response = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": "https://client.example/client.json",
            "redirect_uri": "http://127.0.0.1:9876/callback",
            "code_challenge": "abc",
            "code_challenge_method": "plain",
        },
    )
    assert response.status_code == 400
    assert called["count"] == 0


def test_cimd_rejects_cgnat_and_special_use(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    settings.non_production = False
    settings.cimd_allow_http = False
    settings.cimd_allow_private = False

    def fake_getaddrinfo(host, *args, **kwargs):
        mapping = {
            "cgnat.example": "100.64.0.8",
            "docs.example": "192.0.2.10",
            "meta.example": "169.254.169.254",
        }
        ip = mapping[host]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    for host in ("cgnat.example", "docs.example", "meta.example"):
        with pytest.raises(CimdError):
            validate_client_id_url(f"https://{host}/client.json", settings)


def test_cimd_flags_do_not_allow_http_in_production(settings: Settings) -> None:
    settings.non_production = False
    with pytest.raises(CimdError):
        validate_client_id_url("http://127.0.0.1:9/client.json", settings)


def test_global_unicast_classification() -> None:
    import ipaddress

    assert is_global_unicast(ipaddress.ip_address("8.8.8.8"))
    assert not is_global_unicast(ipaddress.ip_address("100.64.0.1"))
    assert not is_global_unicast(ipaddress.ip_address("127.0.0.1"))
    assert not is_global_unicast(ipaddress.ip_address("10.0.0.1"))
    assert not is_global_unicast(ipaddress.ip_address("224.0.0.1"))
    assert not is_global_unicast(ipaddress.ip_address("::ffff:127.0.0.1"))


def test_cimd_fetch_rate_limit(client: TestClient, settings: Settings) -> None:
    settings.cimd_fetch_limit = 1
    reset_cimd_limiter()
    server = HTTPServer(("127.0.0.1", 0), _CimdHandler)
    port = server.server_address[1]
    client_id = f"http://127.0.0.1:{port}/client.json"
    redirect_uri = "http://127.0.0.1:9876/callback"
    _CimdHandler.document = {
        "client_id": client_id,
        "client_name": "CIMD Test Client",
        "redirect_uris": [redirect_uri],
        "token_endpoint_auth_method": "none",
    }
    _CimdHandler.content_type = "application/json"
    _CimdHandler.body_override = None
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        login_admin(client)
        _verifier, challenge = pkce_pair()
        params = {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": "http://testserver/mcp/demo",
        }
        first = client.get("/authorize", params=params)
        assert first.status_code == 200
        settings.cimd_fetch_limit = 1
        reset_cimd_limiter()

        async def run() -> None:
            await fetch_cimd(client_id, settings)
            with pytest.raises(CimdError, match="rate limit"):
                await fetch_cimd(client_id, settings)

        asyncio.run(run())
    finally:
        server.shutdown()
        server.server_close()
