"""One client's large or malformed traffic must not take a stdio server away from the others."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from conauth.config import McpServerConfig
from conauth.mcp import stdio
from conauth.mcp.stdio import StdioUpstream

SERVER = '''
import json, os, sys, time
for line in sys.stdin:
    message = json.loads(line)
    request_id = message.get("id")
    if request_id is None:
        continue
    params = message.get("params") or {}
    name = params.get("name")
    text = "ok"
    if name == "big":
        text = "a" * params["arguments"]["size"]
    elif name == "stderr":
        sys.stderr.write("e" * params["arguments"]["size"] + "\\n"); sys.stderr.flush()
    elif name == "collide":
        print(json.dumps({"jsonrpc": "2.0", "id": request_id, "method": "roots/list"}))
        print(json.dumps({"jsonrpc": "2.0", "id": [], "result": {}}))
    elif name == "close":
        os.close(1); time.sleep(60)
    result = {"content": [{"type": "text", "text": text}], "tools": [], "serverInfo": {"name": "t"}}
    print(json.dumps({"jsonrpc": "2.0", "id": request_id, "result": result}), flush=True)
'''


@pytest.fixture
async def upstream(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[StdioUpstream]:
    monkeypatch.setattr(stdio, "MAX_MESSAGE_BYTES", 256 * 1024)
    config = McpServerConfig(command=sys.executable, args=["-c", SERVER], cwd=str(tmp_path))
    server = StdioUpstream("robust", config)
    await server.start()
    assert server.status == "running", server.last_error
    yield server
    await server.stop()


async def _call(server: StdioUpstream, name: str, timeout: float = 5, **arguments) -> str:
    message = await asyncio.wait_for(
        server.request("tools/call", {"name": name, "arguments": arguments}), timeout=timeout
    )
    return message["result"]["content"][0]["text"]


async def test_large_messages(upstream: StdioUpstream) -> None:
    assert len(await _call(upstream, "big", size=200 * 1024)) == 200 * 1024
    # Over the limit: that call fails, and the server keeps answering everyone else.
    with pytest.raises(TimeoutError):
        await _call(upstream, "big", timeout=0.5, size=900 * 1024)
    assert await _call(upstream, "ping") == "ok"
    assert await _call(upstream, "stderr", size=900 * 1024) == "ok"
    assert await _call(upstream, "stderr", size=900 * 1024) == "ok"


async def test_server_messages_are_not_taken_for_answers(upstream: StdioUpstream) -> None:
    assert await _call(upstream, "collide") == "ok"


async def test_server_that_closes_its_output_is_restarted(upstream: StdioUpstream) -> None:
    with pytest.raises((RuntimeError, TimeoutError)):
        await _call(upstream, "close")
    for _ in range(100):
        if upstream.status == "running":
            break
        await asyncio.sleep(0.05)
    assert await _call(upstream, "ping") == "ok"
