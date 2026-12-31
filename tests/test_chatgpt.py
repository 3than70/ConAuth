"""OAuth connection as ChatGPT performs it, per https://developers.openai.com/plugins/build/auth."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from conauth.db import OAuthClient, session_scope, utcnow
from conauth.oauth.cimd import CimdError, _parse_document
from conauth.oauth.routes import expire_unused_clients
from conauth.settings import Settings
from fastapi.testclient import TestClient

from tests.oauth_helpers import authorize_code, pkce_pair

RESOURCE = "http://testserver/mcp/demo"
REDIRECT_URI = "https://chatgpt.com/connector/oauth/BpZIpxL-aggt"


def chatgpt_document(client_id: str) -> dict:
    """ChatGPT's metadata document, with only the client_id changed.

    Copied from a report of https://chatgpt.com/oauth/{callback_id}/client.json:
    https://community.auth0.com/t/203817
    """
    return {
        "client_id": client_id,
        "client_uri": "https://chatgpt.com/",
        "redirect_uris": [REDIRECT_URI],
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "client_name": "ChatGPT",
        "logo_uri": "https://persistent.oaistatic.com/sonic/misc/openai-logo.png",
        "token_endpoint_auth_signing_alg": "RS256",
        "jwks_uri": "https://chatgpt.com/oauth/jwks.json",
    }


@pytest.fixture
def cimd_client_id() -> Iterator[str]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps(chatgpt_document(client_id)).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    client_id = f"http://127.0.0.1:{server.server_address[1]}/oauth/BpZIpxL-aggt/client.json"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield client_id
    finally:
        server.shutdown()
        server.server_close()


def discover(client: TestClient) -> dict:
    challenge = client.post("/mcp/demo", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert challenge.status_code == 401
    metadata_url = challenge.headers["www-authenticate"].split('resource_metadata="')[1].split('"')[0]
    protected = client.get(metadata_url).json()
    assert protected["resource"] == RESOURCE
    metadata = client.get(f"{protected['authorization_servers'][0]}/.well-known/oauth-authorization-server").json()
    assert "S256" in metadata["code_challenge_methods_supported"]
    return metadata


def connect(client: TestClient, client_id: str, scope: str = "mcp:tools") -> dict:
    verifier, challenge = pkce_pair()
    code = authorize_code(client, client_id, REDIRECT_URI, challenge, resource=RESOURCE, scope=scope)
    response = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": client_id,
            "code_verifier": verifier,
            "resource": RESOURCE,
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def refresh(client: TestClient, client_id: str, refresh_token: str):
    return client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
            "resource": RESOURCE,
        },
    )


def call_echo(client: TestClient, access_token: str) -> str:
    headers = {
        "Accept": "application/json, text/event-stream",
        "Authorization": f"Bearer {access_token}",
        "Origin": "https://chatgpt.com",
    }
    init = client.post(
        "/mcp/demo",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "openai-mcp", "version": "1.0.0"},
            },
        },
        headers=headers,
    )
    assert init.status_code == 200, init.text
    headers["Mcp-Session-Id"] = init.headers["mcp-session-id"]
    client.post("/mcp/demo", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=headers)
    result = client.post(
        "/mcp/demo",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {"message": "from chatgpt"}},
        },
        headers=headers,
    )
    assert result.status_code == 200, result.text
    return result.text


def test_chatgpt_connects_with_cimd(client: TestClient, cimd_client_id: str) -> None:
    metadata = discover(client)
    assert metadata["client_id_metadata_document_supported"] is True
    # ChatGPT picks a method both sides list. Only "none" may be shared until ConAuth verifies assertions.
    shared = {"none", "private_key_jwt"} & set(metadata["token_endpoint_auth_methods_supported"])
    assert shared == {"none"}

    tokens = connect(client, cimd_client_id)
    assert "from chatgpt" in call_echo(client, tokens["access_token"])
    refreshed = refresh(client, cimd_client_id, tokens["refresh_token"])
    assert refreshed.status_code == 200, refreshed.text
    assert "from chatgpt" in call_echo(client, refreshed.json()["access_token"])


def register_chatgpt(client: TestClient) -> str:
    response = client.post(
        discover(client)["registration_endpoint"],
        json={
            "client_name": "ChatGPT",
            "redirect_uris": [REDIRECT_URI],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()["client_id"]


def test_chatgpt_connects_with_dcr(client: TestClient) -> None:
    client_id = register_chatgpt(client)
    tokens = connect(client, client_id)
    assert "from chatgpt" in call_echo(client, tokens["access_token"])
    refreshed = refresh(client, client_id, tokens["refresh_token"])
    assert refreshed.status_code == 200, refreshed.text


def test_dcr_client_in_use_does_not_expire(client: TestClient, settings: Settings) -> None:
    # ChatGPT registers once per connection, then only refreshes its token.
    client_id = register_chatgpt(client)
    tokens = connect(client, client_id)
    with session_scope() as session:
        row = session.get(OAuthClient, client_id)
        row.last_used_at = utcnow() - timedelta(seconds=settings.unused_client_ttl + 60)
    refreshed = refresh(client, client_id, tokens["refresh_token"])
    assert refreshed.status_code == 200, refreshed.text
    expire_unused_clients(settings)
    again = refresh(client, client_id, refreshed.json()["refresh_token"])
    assert again.status_code == 200, again.text


@pytest.mark.parametrize("supported", [None, [], ["private_key_jwt"], "none"])
def test_cimd_needs_none_when_private_key_jwt_is_preferred(supported: object) -> None:
    client_id = "https://client.example/client.json"
    document = {**chatgpt_document(client_id), "token_endpoint_auth_methods_supported": supported}
    with pytest.raises(CimdError, match="private_key_jwt"):
        _parse_document(client_id, document)


def authorize_page(client: TestClient, client_id: str, scope: str) -> str:
    _verifier, challenge = pkce_pair()
    response = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT_URI,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": scope,
            "resource": RESOURCE,
        },
    )
    assert response.status_code == 200
    return response.text


@pytest.mark.parametrize(
    ("grant_types", "scope", "refreshes"),
    [
        (["authorization_code", "refresh_token"], "mcp:tools", True),
        (["authorization_code"], "mcp:tools", False),
        (["authorization_code"], "mcp:tools offline_access", False),
        (None, "mcp:tools", False),
        (None, "mcp:tools offline_access", True),
    ],
)
def test_refresh_token_follows_declared_grants(
    client: TestClient, grant_types: list[str] | None, scope: str, refreshes: bool
) -> None:
    body = {"redirect_uris": [REDIRECT_URI], "token_endpoint_auth_method": "none"}
    if grant_types is not None:
        body["grant_types"] = grant_types
    client_id = client.post("/register", json=body).json()["client_id"]
    tokens = connect(client, client_id, scope)
    assert tokens["scope"] == scope
    assert ("refresh_token" in tokens) is refreshes
    page = authorize_page(client, client_id, scope)
    assert ("Stays connected without asking again, for up to 30 days" in page) is refreshes
