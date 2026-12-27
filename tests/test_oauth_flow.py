from fastapi.testclient import TestClient

from tests.oauth_helpers import authorize_code, pkce_pair, register_client


def test_dcr_rejects_non_https_remote_redirect(client: TestClient) -> None:
    response = client.post(
        "/register",
        json={"redirect_uris": ["http://evil.example/callback"], "token_endpoint_auth_method": "none"},
    )
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_redirect_uri"


def test_authorize_requires_pkce_s256(client: TestClient) -> None:
    registered = register_client(client)
    response = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": registered["client_id"],
            "redirect_uri": "http://127.0.0.1:9876/callback",
            "code_challenge": "abc",
            "code_challenge_method": "plain",
        },
    )
    assert response.status_code == 400


def test_full_authorization_code_pkce_refresh_and_revoke(client: TestClient) -> None:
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
    assert token.status_code == 200, token.text
    payload = token.json()
    assert payload["token_type"] == "Bearer"
    assert payload["access_token"]
    assert payload["refresh_token"]
    assert "offline_access" in payload["scope"]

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

    refreshed = client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": payload["refresh_token"],
            "client_id": registered["client_id"],
            "resource": "http://testserver/mcp/demo",
        },
    )
    assert refreshed.status_code == 200, refreshed.text
    rotated = refreshed.json()
    assert rotated["access_token"] != payload["access_token"]
    assert rotated["refresh_token"] != payload["refresh_token"]

    reuse_refresh = client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": payload["refresh_token"],
            "client_id": registered["client_id"],
        },
    )
    assert reuse_refresh.status_code == 400

    revoke = client.post("/revoke", data={"token": rotated["refresh_token"]})
    assert revoke.status_code == 200

    after_revoke = client.post(
        "/mcp/demo",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        headers={
            "Authorization": f"Bearer {rotated['access_token']}",
            "Accept": "application/json",
        },
    )
    assert after_revoke.status_code == 401


def test_token_rejects_bad_pkce_verifier(client: TestClient) -> None:
    registered = register_client(client)
    _verifier, challenge = pkce_pair()
    redirect_uri = "http://127.0.0.1:9876/callback"
    code = authorize_code(client, registered["client_id"], redirect_uri, challenge)
    response = client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": registered["client_id"],
            "code_verifier": "wrong-verifier",
            "resource": "http://testserver/mcp/demo",
        },
    )
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_grant"
