"""HTTP upstream session recovery and status, against a server that enforces sessions."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from conauth.config import McpServerConfig
from conauth.demo_mcp import handle
from conauth.mcp.http import HttpUpstream

CALL = {"name": "ping", "arguments": {}}
CLIENT_INIT = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "0"}}


class FakeServer:
    """`lost` is the answer to an unknown session. `strict` refuses a second initialize, like the TypeScript SDK."""

    def __init__(self, lost: tuple[int, str] = (404, "Session not found"), strict: bool = False) -> None:
        self.lost = lost
        self.strict = strict
        self.up = True
        self.sessions: set[str] = set()
        self.initializes = 0
        self.calls = 0
        self.override: httpx.Response | Exception | None = None

    def restart(self) -> None:
        self.sessions.clear()

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0)
        if not self.up:
            raise httpx.ConnectError("connection refused")
        payload = json.loads(request.content)
        session = request.headers.get("mcp-session-id")
        if session and session not in self.sessions:
            return httpx.Response(self.lost[0], text=self.lost[1])
        headers = {}
        if payload["method"] == "initialize":
            if session and self.strict:
                return httpx.Response(400, text="Invalid Request: Server already initialized")
            if not session:
                self.initializes += 1
                session = f"session-{self.initializes}"
                self.sessions.add(session)
                headers["Mcp-Session-Id"] = session
        elif not session:
            return httpx.Response(400, text="Bad Request: Mcp-Session-Id header is required")
        if payload["method"] == "tools/call":
            self.calls += 1
            if isinstance(self.override, Exception):
                raise self.override
            if self.override is not None:
                return self.override
        response = handle(payload)
        if response is None:
            return httpx.Response(202)
        return httpx.Response(200, json=response, headers=headers)


@pytest.fixture
def connect(monkeypatch):
    real_client = httpx.AsyncClient

    async def _connect(server: FakeServer) -> HttpUpstream:
        monkeypatch.setattr(
            "conauth.mcp.http.httpx.AsyncClient",
            lambda **kwargs: real_client(transport=httpx.MockTransport(server), **kwargs),
        )
        upstream = HttpUpstream("remote", McpServerConfig(transport="http", url="http://127.0.0.1:9/mcp"))
        await upstream.start()
        return upstream

    return _connect


def _text(message: dict) -> str:
    return message["result"]["content"][0]["text"]


@pytest.mark.parametrize(
    "lost",
    [
        (404, "Session not found"),
        (400, "Bad Request: No valid session ID provided"),
        (400, "Bad Request: Server not initialized"),
    ],
)
async def test_call_recovers_after_upstream_restart(connect, lost) -> None:
    server = FakeServer(lost=lost)
    upstream = await connect(server)
    server.restart()
    assert _text(await upstream.request("tools/call", CALL)) == "pong"
    assert (server.initializes, server.calls) == (2, 1)
    assert upstream.status == "running"


async def test_client_initialize_recovers_after_upstream_restart(connect) -> None:
    server = FakeServer()
    upstream = await connect(server)
    server.restart()
    message = await upstream.request("initialize", CLIENT_INIT)
    assert message["result"]["serverInfo"]
    assert server.initializes == 2


async def test_notification_recovers_after_upstream_restart(connect) -> None:
    server = FakeServer()
    upstream = await connect(server)
    server.restart()
    await upstream.notify("notifications/initialized")
    assert server.initializes == 2


async def test_client_initialize_when_upstream_refuses_a_second_one(connect) -> None:
    server = FakeServer(strict=True)
    upstream = await connect(server)
    message = await upstream.request("initialize", CLIENT_INIT)
    assert message["result"]["serverInfo"] == upstream.server_info
    assert _text(await upstream.request("tools/call", CALL)) == "pong"
    assert server.initializes == 1


async def test_concurrent_calls_open_one_new_session(connect) -> None:
    server = FakeServer()
    upstream = await connect(server)
    server.restart()
    results = await asyncio.gather(*(upstream.request("tools/call", CALL) for _ in range(5)))
    assert [_text(item) for item in results] == ["pong"] * 5
    assert (server.initializes, server.calls) == (2, 5)


async def test_status_follows_upstream_down_and_back(connect) -> None:
    server = FakeServer()
    upstream = await connect(server)
    server.up = False
    with pytest.raises(httpx.ConnectError):
        await upstream.request("tools/call", CALL)
    assert (upstream.status, upstream.last_error) == ("error", "upstream unreachable")
    server.up = True
    server.restart()
    assert _text(await upstream.request("tools/call", CALL)) == "pong"
    assert (upstream.status, upstream.last_error) == ("running", "")


async def test_status_recovers_when_upstream_was_down_at_startup(connect) -> None:
    server = FakeServer()
    server.up = False
    upstream = await connect(server)
    assert (upstream.status, upstream.last_error) == ("error", "upstream failed to start")
    server.up = True
    assert _text(await upstream.request("tools/call", CALL)) == "pong"
    assert (upstream.status, upstream.last_error) == ("running", "")


async def test_upstream_that_always_loses_sessions_is_not_retried_forever(connect) -> None:
    server = FakeServer()
    upstream = await connect(server)
    server.override = httpx.Response(404, text="Session not found")
    with pytest.raises(RuntimeError):
        await upstream.request("tools/call", CALL)
    assert (server.initializes, server.calls) == (2, 2)
    assert upstream.status == "error"


@pytest.mark.parametrize(
    "failure", [httpx.ReadTimeout("slow tool"), httpx.Response(400, text="bad params"), httpx.Response(500)]
)
async def test_other_failures_are_not_replayed(connect, failure) -> None:
    server = FakeServer()
    upstream = await connect(server)
    server.override = failure
    with pytest.raises((RuntimeError, httpx.ReadTimeout)):
        await upstream.request("tools/call", CALL)
    assert (server.initializes, server.calls) == (1, 1)
    assert upstream.status == "running"


async def test_bad_request_that_mentions_a_session_keeps_the_shared_one(connect) -> None:
    server = FakeServer()
    upstream = await connect(server)
    server.override = httpx.Response(400, text="invalid argument: No valid session ID provided")
    with pytest.raises(RuntimeError):
        await upstream.request("tools/call", CALL)
    assert (server.initializes, server.calls) == (1, 1)
