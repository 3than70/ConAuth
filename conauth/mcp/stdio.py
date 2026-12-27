"""Supervised stdio MCP subprocess with isolated environment."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from typing import Any

from conauth.config import McpServerConfig

logger = logging.getLogger("conauth.stdio")

SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "HOME", "USER", "TMPDIR")


def isolated_env(extra: dict[str, str]) -> dict[str, str]:
    env = {key: os.environ[key] for key in SAFE_ENV_KEYS if key in os.environ}
    env.update(extra)
    env.setdefault("PYTHONUNBUFFERED", "1")
    return env


class StdioUpstream:
    def __init__(self, server_id: str, config: McpServerConfig) -> None:
        self.server_id = server_id
        self.config = config
        self.proc: asyncio.subprocess.Process | None = None
        self._pending: dict[Any, asyncio.Future[dict[str, Any]]] = {}
        self._next_id = 1
        self._write_lock = asyncio.Lock()
        self._reader_task: asyncio.Task[None] | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._supervisor_task: asyncio.Task[None] | None = None
        self._stopped = asyncio.Event()
        self._ready = asyncio.Event()
        self.status = "stopped"
        self.last_error = ""
        self.tools: list[dict[str, Any]] = []
        self.server_info: dict[str, Any] = {}
        self.protocol_version = "2025-03-26"
        self._backoff = 0.5

    async def start(self) -> None:
        self._stopped.clear()
        self._supervisor_task = asyncio.create_task(self._supervise(), name=f"stdio-{self.server_id}")
        try:
            await asyncio.wait_for(self._ready.wait(), timeout=15)
        except TimeoutError:
            self.last_error = self.last_error or "stdio server failed to become ready"

    async def stop(self) -> None:
        self._stopped.set()
        self._ready.clear()
        await self._kill()
        if self._supervisor_task:
            self._supervisor_task.cancel()
            try:
                await self._supervisor_task
            except asyncio.CancelledError:
                pass
        self.status = "stopped"

    async def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self._ready.is_set():
            raise RuntimeError(f"MCP server '{self.server_id}' is not ready")
        return await self._rpc(method, params or {})

    async def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        await self._write(payload)

    async def _supervise(self) -> None:
        while not self._stopped.is_set():
            try:
                await self._spawn_and_init()
                self._backoff = 0.5
                assert self.proc is not None
                await self.proc.wait()
                if self._stopped.is_set():
                    break
                self.status = "restarting"
                self.last_error = f"process exited with code {self.proc.returncode}"
                logger.warning("%s exited (%s); restarting", self.server_id, self.proc.returncode)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                self.status = "error"
                self.last_error = str(exc)
                logger.exception("stdio server %s failed: %s", self.server_id, exc)
            self._fail_pending("upstream process restarted")
            self._ready.clear()
            if self._stopped.is_set():
                break
            await asyncio.sleep(self._backoff)
            self._backoff = min(self._backoff * 2, 8)

    async def _spawn_and_init(self) -> None:
        await self._kill()
        self.status = "starting"
        assert self.config.command is not None
        self.proc = await asyncio.create_subprocess_exec(
            self.config.command,
            *self.config.args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=isolated_env(self.config.env),
            cwd=self.config.cwd,
        )
        self._reader_task = asyncio.create_task(self._read_loop())
        self._stderr_task = asyncio.create_task(self._stderr_loop())
        init = await self._rpc(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "conauth", "version": "1.0.0"},
            },
        )
        result = init.get("result") or {}
        self.protocol_version = result.get("protocolVersion") or "2025-03-26"
        self.server_info = result.get("serverInfo") or {}
        await self.notify("notifications/initialized")
        listed = await self._rpc("tools/list", {})
        self.tools = (listed.get("result") or {}).get("tools") or []
        self.status = "running"
        self.last_error = ""
        self._ready.set()

    async def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        loop = asyncio.get_running_loop()
        future: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending[req_id] = future
        await self._write({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        try:
            return await asyncio.wait_for(future, timeout=30)
        finally:
            self._pending.pop(req_id, None)

    async def _write(self, payload: dict[str, Any]) -> None:
        if self.proc is None or self.proc.stdin is None:
            raise RuntimeError("stdio process is not running")
        line = json.dumps(payload, separators=(",", ":")) + "\n"
        async with self._write_lock:
            self.proc.stdin.write(line.encode("utf-8"))
            await self.proc.stdin.drain()

    async def _read_loop(self) -> None:
        assert self.proc is not None and self.proc.stdout is not None
        while True:
            line = await self.proc.stdout.readline()
            if not line:
                break
            text = line.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                message = json.loads(text)
            except json.JSONDecodeError:
                logger.warning("%s wrote non-JSON stdout", self.server_id)
                continue
            if isinstance(message, list):
                for item in message:
                    if isinstance(item, dict):
                        self._dispatch(item)
            elif isinstance(message, dict):
                self._dispatch(message)

    def _dispatch(self, message: dict[str, Any]) -> None:
        req_id = message.get("id")
        future = self._pending.get(req_id)
        if future and not future.done():
            future.set_result(message)

    async def _stderr_loop(self) -> None:
        assert self.proc is not None and self.proc.stderr is not None
        while True:
            line = await self.proc.stderr.readline()
            if not line:
                break
            logger.info("%s stderr: %s", self.server_id, line.decode("utf-8", errors="replace").rstrip())

    def _fail_pending(self, reason: str) -> None:
        for future in list(self._pending.values()):
            if not future.done():
                future.set_exception(RuntimeError(reason))
        self._pending.clear()

    async def _kill(self) -> None:
        if self._reader_task:
            self._reader_task.cancel()
        if self._stderr_task:
            self._stderr_task.cancel()
        if self.proc and self.proc.returncode is None:
            self.proc.terminate()
            try:
                await asyncio.wait_for(self.proc.wait(), timeout=3)
            except TimeoutError:
                self.proc.kill()
                await self.proc.wait()
        self.proc = None
