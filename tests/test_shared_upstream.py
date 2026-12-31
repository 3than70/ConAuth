"""Clients share one upstream, so one client must not cancel another's request."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from conauth.config import AppConfig
from conauth.mcp.manager import McpManager


class FakeUpstream:
    def __init__(self) -> None:
        self.next_id = 10
        self.release = asyncio.Event()
        self.notified: list[tuple[str, dict[str, Any]]] = []

    async def request(self, method: str, params: dict[str, Any], on_id) -> dict[str, Any]:
        self.next_id += 1
        on_id(self.next_id)
        await self.release.wait()
        return {"jsonrpc": "2.0", "id": self.next_id, "result": {}}

    async def notify(self, method: str, params: dict[str, Any]) -> None:
        self.notified.append((method, params))


@pytest.fixture
def shared() -> tuple[McpManager, FakeUpstream]:
    manager = McpManager(AppConfig())
    upstream = FakeUpstream()
    manager.upstreams["demo"] = upstream  # type: ignore[assignment]
    return manager, upstream


def _cancel(request_id: Any) -> dict[str, Any]:
    params = {"requestId": request_id, "reason": "user"}
    return {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": params}


async def test_cancellation_reaches_only_the_callers_request(shared) -> None:
    manager, upstream = shared
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "slow"}}
    first = asyncio.create_task(manager.forward("demo", call, "session-a"))
    second = asyncio.create_task(manager.forward("demo", call, "session-b"))
    await asyncio.sleep(0)

    await manager.forward("demo", _cancel(11), "session-b")
    await manager.forward("demo", _cancel("1"), "session-b")
    await manager.forward("demo", _cancel(1), None)
    assert upstream.notified == []

    await manager.forward("demo", _cancel(1), "session-b")
    assert upstream.notified == [("notifications/cancelled", {"requestId": 12, "reason": "user"})]

    upstream.release.set()
    assert [message["id"] for message in await asyncio.gather(first, second)] == [1, 1]
    await manager.forward("demo", _cancel(1), "session-a")
    assert len(upstream.notified) == 1
    assert manager._running == {}
