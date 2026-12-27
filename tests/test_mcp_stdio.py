from fastapi.testclient import TestClient

from tests.oauth_helpers import authorize_code, pkce_pair, register_client

MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


def _initialize(client: TestClient, token: str) -> str:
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
        headers={**MCP_HEADERS, "Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200, response.text
    session_id = response.headers.get("mcp-session-id")
    assert session_id
    body = response.json()
    assert body["result"]["serverInfo"]["name"] == "conauth-demo"
    notify = client.post(
        "/mcp/demo",
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        headers={
            **MCP_HEADERS,
            "Authorization": f"Bearer {token}",
            "Mcp-Session-Id": session_id,
        },
    )
    assert notify.status_code == 202
    return session_id


def test_static_token_stdio_tool_call(client: TestClient) -> None:
    session_id = _initialize(client, "static-test-token-please-do-not-use")
    listed = client.post(
        "/mcp/demo",
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        headers={
            **MCP_HEADERS,
            "Authorization": "Bearer static-test-token-please-do-not-use",
            "Mcp-Session-Id": session_id,
        },
    )
    assert listed.status_code == 200, listed.text
    names = {tool["name"] for tool in listed.json()["result"]["tools"]}
    assert {"echo", "add", "ping"} <= names

    called = client.post(
        "/mcp/demo",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {"message": "hello-conauth"}},
        },
        headers={
            **MCP_HEADERS,
            "Authorization": "Bearer static-test-token-please-do-not-use",
            "Mcp-Session-Id": session_id,
        },
    )
    assert called.status_code == 200, called.text
    assert called.json()["result"]["content"][0]["text"] == "hello-conauth"


def test_oauth_token_stdio_end_to_end(client: TestClient) -> None:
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
    access = token.json()["access_token"]
    session_id = _initialize(client, access)
    called = client.post(
        "/mcp/demo",
        json={
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "add", "arguments": {"a": 2, "b": 40}},
        },
        headers={
            **MCP_HEADERS,
            "Authorization": f"Bearer {access}",
            "Mcp-Session-Id": session_id,
        },
    )
    assert called.status_code == 200, called.text
    assert called.json()["result"]["content"][0]["text"] == "42.0"


def test_sse_response_when_json_not_accepted(client: TestClient) -> None:
    response = client.post(
        "/mcp/demo",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "t", "version": "0"},
            },
        },
        headers={
            "Authorization": "Bearer static-test-token-please-do-not-use",
            "Accept": "text/event-stream",
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 200
    assert "text/event-stream" in response.headers["content-type"]
    assert "data:" in response.text
    assert "conauth-demo" in response.text


def test_token_audience_is_enforced(client: TestClient) -> None:
    registered = register_client(client)
    verifier, challenge = pkce_pair()
    redirect_uri = "http://127.0.0.1:9876/callback"
    code = authorize_code(
        client,
        registered["client_id"],
        redirect_uri,
        challenge,
        resource="http://testserver/mcp/other",
    )
    token = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": registered["client_id"],
            "code_verifier": verifier,
            "resource": "http://testserver/mcp/other",
        },
    )
    assert token.status_code == 200
    denied = client.post(
        "/mcp/demo",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        headers={
            "Authorization": f"Bearer {token.json()['access_token']}",
            "Accept": "application/json",
        },
    )
    assert denied.status_code == 401
