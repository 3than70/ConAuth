from __future__ import annotations

import pytest
from conauth.app import create_app
from conauth.settings import Settings
from fastapi.testclient import TestClient

from tests.conftest import TEST_STATIC_TOKEN


def _chunks(total: int):
    yield b'{"redirect_uris":["http://localhost/"],"client_name":"'
    for _ in range(total // 1024):
        yield b"a" * 1024
    yield b'"}'


@pytest.mark.parametrize("path", ["/register", "/token", "/login", "/revoke"])
def test_large_bodies_are_refused(client: TestClient, path: str) -> None:
    assert client.post(path, content=b"a" * (65 * 1024)).status_code == 413
    # No Content-Length: the limit applies while the body is read.
    content_type = "application/json" if path == "/register" else "application/x-www-form-urlencoded"
    response = client.post(path, content=_chunks(80 * 1024), headers={"Content-Type": content_type})
    assert response.status_code == 413


def test_mcp_has_its_own_limit(settings: Settings) -> None:
    settings.mcp_max_body_bytes = 200 * 1024
    headers = {"Authorization": f"Bearer {TEST_STATIC_TOKEN}"}
    with TestClient(create_app(settings)) as client:
        body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"pad": "a" * 100 * 1024}}
        assert client.post("/mcp/demo", json=body, headers=headers).status_code == 200
        body["params"] = {"pad": "a" * 201 * 1024}
        assert client.post("/mcp/demo", json=body, headers=headers).status_code == 413


def test_registration_limits_redirect_uris(client: TestClient) -> None:
    many = [f"https://client.example/{index}" for index in range(21)]
    assert client.post("/register", json={"redirect_uris": many}).status_code == 400
    assert client.post("/register", json={"redirect_uris": many[:20]}).status_code == 201
    long = "https://client.example/" + "a" * 2048
    assert client.post("/register", json={"redirect_uris": [long]}).status_code == 400
