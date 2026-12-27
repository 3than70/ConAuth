from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from conauth.app import create_app
from conauth.demo_mcp import handle
from conauth.settings import Settings, reset_settings
from fastapi.testclient import TestClient


class _HttpMcp(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length) or b"{}")
        response = handle(payload) if isinstance(payload, dict) else None
        if response is None:
            self.send_response(202)
            self.end_headers()
            return
        body = json.dumps(response).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Mcp-Session-Id", "upstream-session")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def test_http_upstream_bridge(tmp_path: Path, monkeypatch) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _HttpMcp)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    config_path = tmp_path / "conauth.yaml"
    config_path.write_text(
        f"mcp_servers:\n  remote:\n    url: http://127.0.0.1:{port}/mcp\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("CONAUTH_PUBLIC_URL", "http://testserver")
    monkeypatch.setenv("CONAUTH_ADMIN_PASSWORD", "test-admin-password")
    monkeypatch.setenv("CONAUTH_SECRET_KEY", "test-secret-key-please-change-now")
    monkeypatch.setenv("CONAUTH_DATABASE_URL", f"sqlite:///{tmp_path / 'conauth.db'}")
    monkeypatch.setenv("CONAUTH_CONFIG", str(config_path))
    monkeypatch.setenv("CONAUTH_STATIC_TOKEN", "static-test-token-please-do-not-use")
    monkeypatch.setenv("CONAUTH_STATIC_TOKEN_SERVERS", "remote")
    monkeypatch.setenv("CONAUTH_LOGIN_DELAY_BASE", "0")
    monkeypatch.setenv("CONAUTH_NON_PRODUCTION", "true")
    reset_settings()
    settings = Settings()
    try:
        with TestClient(create_app(settings)) as client:
            init = client.post(
                "/mcp/remote",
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
                headers={
                    "Authorization": "Bearer static-test-token-please-do-not-use",
                    "Accept": "application/json",
                },
            )
            assert init.status_code == 200, init.text
            session_id = init.headers["mcp-session-id"]
            called = client.post(
                "/mcp/remote",
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "ping", "arguments": {}},
                },
                headers={
                    "Authorization": "Bearer static-test-token-please-do-not-use",
                    "Accept": "application/json",
                    "Mcp-Session-Id": session_id,
                },
            )
            assert called.status_code == 200, called.text
            assert called.json()["result"]["content"][0]["text"] == "pong"
    finally:
        server.shutdown()
        server.server_close()
