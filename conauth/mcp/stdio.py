"""Supervised stdio MCP subprocess with isolated environment."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import pwd
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from conauth.config import McpServerConfig
from conauth.redact import redact_text

logger = logging.getLogger("conauth.stdio")

SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ")
# One JSON-RPC message is one line. asyncio stops at 64 KiB by default.
MAX_MESSAGE_BYTES = 16 * 1024 * 1024
MCP_USER_NAMES = ("conauth-mcp", "nobody")


def isolated_workdir(server_id: str) -> Path:
    root = Path(tempfile.gettempdir()) / "conauth-mcp" / server_id
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    return root


def isolated_env(extra: dict[str, str], home: str) -> dict[str, str]:
    env = {key: os.environ[key] for key in SAFE_ENV_KEYS if key in os.environ}
    env.setdefault("PATH", "/usr/bin:/bin")
    env["HOME"] = home
    env["TMPDIR"] = home
    env["USER"] = "mcp"
    env["LOGNAME"] = "mcp"
    pythonpath = [entry for entry in sys.path if entry]
    if pythonpath:
        env["PYTHONPATH"] = os.pathsep.join(pythonpath)
    env.update(extra)
    env.setdefault("PYTHONUNBUFFERED", "1")
    return env


def _mcp_ids() -> tuple[int, int] | None:
    if os.geteuid() != 0:
        return None
    for name in MCP_USER_NAMES:
        try:
            entry = pwd.getpwnam(name)
        except KeyError:
            continue
        if entry.pw_uid != 0:
            return entry.pw_uid, entry.pw_gid
    return None


def _landlock_restrict(writable: list[str]) -> None:
    """Best-effort Linux landlock: allow system runtime paths and the child workdir."""
    if sys.platform != "linux":
        return
    try:
        import ctypes
        import ctypes.util
    except ImportError:
        return

    libc_name = ctypes.util.find_library("c")
    if not libc_name:
        return
    libc = ctypes.CDLL(libc_name, use_errno=True)
    sys_create = 444
    sys_add = 445
    sys_restrict = 446
    pr_set_no_new_privs = 38
    libc.prctl(pr_set_no_new_privs, 1, 0, 0, 0)

    class RulesetAttr(ctypes.Structure):
        _fields_ = [("handled_access_fs", ctypes.c_uint64)]

    class PathBeneathAttr(ctypes.Structure):
        _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]

    read_exec = (1 << 0) | (1 << 2) | (1 << 3)  # execute, read_file, read_dir
    write_extra = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 12) | (1 << 13) | (1 << 14)
    handled = read_exec | write_extra
    attr = RulesetAttr(handled)
    ruleset_fd = libc.syscall(sys_create, ctypes.byref(attr), ctypes.sizeof(attr), 0)
    if ruleset_fd < 0:
        return

    def add_path(path: str, access: int) -> None:
        try:
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        except OSError:
            return
        try:
            rule = PathBeneathAttr(access, fd)
            libc.syscall(sys_add, ruleset_fd, 1, ctypes.byref(rule), 0)
        finally:
            os.close(fd)

    read_paths = [
        "/usr",
        "/lib",
        "/lib64",
        "/bin",
        "/sbin",
        "/etc",
        "/opt",
        "/proc",
        "/dev",
        "/sys",
        sys.prefix,
        sys.base_prefix,
        sys.exec_prefix,
        *sys.path,
    ]
    for path in read_paths:
        if os.path.exists(path):
            add_path(path, read_exec | (1 << 1) if path == "/dev" else read_exec)
    for path in writable:
        if path and os.path.exists(path):
            add_path(path, handled)
    libc.syscall(sys_restrict, ruleset_fd, 0)
    os.close(ruleset_fd)


def child_preexec(writable: list[str]) -> None:
    ids = _mcp_ids()
    if ids is not None:
        uid, gid = ids
        os.setgid(gid)
        os.setuid(uid)
    _landlock_restrict(writable)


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
        self._workdir = isolated_workdir(server_id)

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

    async def request(
        self, method: str, params: dict[str, Any] | None = None, on_id: Callable[[int], None] | None = None
    ) -> dict[str, Any]:
        """Send a request. on_id receives the id the server sees, which a cancellation must name."""
        if not self._ready.is_set():
            raise RuntimeError(f"MCP server '{self.server_id}' is not ready")
        return await self._rpc(method, params or {}, on_id)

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
                returncode = await self._wait_until_unusable()
                if self._stopped.is_set():
                    break
                self.status = "restarting"
                self.last_error = "process exited"
                logger.warning("%s exited (%s); restarting", self.server_id, returncode)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                self.status = "error"
                self.last_error = "stdio server failed"
                logger.exception("stdio server %s failed: %s", self.server_id, redact_text(str(exc)))
            self._fail_pending("upstream process restarted")
            self._ready.clear()
            if self._stopped.is_set():
                break
            await asyncio.sleep(self._backoff)
            self._backoff = min(self._backoff * 2, 8)

    async def _wait_until_unusable(self) -> int | None:
        """Return when the process exits or stops being readable, whichever comes first."""
        proc, reader = self.proc, self._reader_task
        assert proc is not None and reader is not None
        exited = asyncio.create_task(proc.wait())
        try:
            await asyncio.wait({exited, reader}, return_when=asyncio.FIRST_COMPLETED)
            await asyncio.wait({exited}, timeout=1)
            return proc.returncode
        finally:
            exited.cancel()

    def _child_cwd(self) -> str:
        if self.config.cwd:
            return self.config.cwd
        return str(self._workdir)

    async def _spawn_and_init(self) -> None:
        await self._kill()
        self.status = "starting"
        assert self.config.command is not None
        workdir = str(self._workdir)
        cwd = self._child_cwd()
        writable = [workdir]
        if self.config.cwd:
            writable.append(self.config.cwd)
        self.proc = await asyncio.create_subprocess_exec(
            self.config.command,
            *self.config.args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=isolated_env(self.config.env, workdir),
            cwd=cwd,
            limit=MAX_MESSAGE_BYTES,
            preexec_fn=lambda: child_preexec(writable),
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

    async def _rpc(
        self, method: str, params: dict[str, Any], on_id: Callable[[int], None] | None = None
    ) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        if on_id is not None:
            on_id(req_id)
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
            try:
                line = await self.proc.stdout.readline()
            except ValueError:
                # readline() dropped what it had buffered. The rest of the line is skipped as non-JSON.
                logger.warning("%s sent a message over %s bytes", self.server_id, MAX_MESSAGE_BYTES)
                continue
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
        # Requests from the server use its own ids, which can match one of ours.
        req_id = message.get("id")
        if "method" in message or not isinstance(req_id, int):
            return
        future = self._pending.get(req_id)
        if future and not future.done():
            future.set_result(message)

    async def _stderr_loop(self) -> None:
        assert self.proc is not None and self.proc.stderr is not None
        while True:
            try:
                line = await self.proc.stderr.readline()
            except ValueError:
                continue
            if not line:
                break
            text = line.decode("utf-8", errors="replace").rstrip()
            logger.debug("%s stderr: %s", self.server_id, redact_text(text))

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
