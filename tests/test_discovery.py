from fastapi.testclient import TestClient


def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_rfc8414_authorization_server_metadata(client: TestClient) -> None:
    response = client.get("/.well-known/oauth-authorization-server")
    assert response.status_code == 200
    data = response.json()
    assert data["issuer"] == "http://testserver"
    assert data["authorization_endpoint"] == "http://testserver/authorize"
    assert data["token_endpoint"] == "http://testserver/token"
    assert data["registration_endpoint"] == "http://testserver/register"
    assert data["code_challenge_methods_supported"] == ["S256"]
    assert "offline_access" in data["scopes_supported"]
    assert data["client_id_metadata_document_supported"] is True
    assert "authorization_code" in data["grant_types_supported"]
    assert "refresh_token" in data["grant_types_supported"]


def test_openid_configuration_includes_pkce(client: TestClient) -> None:
    response = client.get("/.well-known/openid-configuration")
    assert response.status_code == 200
    assert response.json()["code_challenge_methods_supported"] == ["S256"]


def test_rfc9728_protected_resource_metadata(client: TestClient) -> None:
    root = client.get("/.well-known/oauth-protected-resource")
    assert root.status_code == 200
    assert root.json()["authorization_servers"] == ["http://testserver"]
    assert root.json()["resource"] == "http://testserver"

    scoped = client.get("/.well-known/oauth-protected-resource/mcp/demo")
    assert scoped.status_code == 200
    assert scoped.json()["resource"] == "http://testserver/mcp/demo"
    assert scoped.json()["authorization_servers"] == ["http://testserver"]
    assert "mcp:tools" in scoped.json()["scopes_supported"]


def test_mcp_401_includes_resource_metadata(client: TestClient) -> None:
    response = client.post(
        "/mcp/demo",
        json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        headers={"Accept": "application/json"},
    )
    assert response.status_code == 401
    header = response.headers["www-authenticate"]
    assert "Bearer" in header
    assert 'resource_metadata="http://testserver/.well-known/oauth-protected-resource/mcp/demo"' in header
