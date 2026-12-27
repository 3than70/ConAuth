from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from fastapi.testclient import TestClient

from tests.oauth_helpers import authorize_code, login_admin, pkce_pair


class _CimdHandler(BaseHTTPRequestHandler):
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


def test_cimd_authorization_flow(client: TestClient) -> None:
    server = HTTPServer(("127.0.0.1", 0), _CimdHandler)
    port = server.server_address[1]
    client_id = f"http://127.0.0.1:{port}/client.json"
    redirect_uri = "http://127.0.0.1:9876/callback"
    _CimdHandler.document = {
        "client_id": client_id,
        "client_name": "CIMD Test Client",
        "redirect_uris": [redirect_uri],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
    }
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
