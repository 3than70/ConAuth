"""An MCP process must not read the secrets ConAuth keeps in its working directory."""

from __future__ import annotations

import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from conauth.config import McpServerConfig
from conauth.mcp.stdio import StdioUpstream, child_access, landlock_abi

REPO = Path(__file__).resolve().parents[1]
READER = """
import json, sys
import conauth.demo_mcp
def read(path):
    try:
        return open(path).read()
    except OSError as exc:
        return type(exc).__name__
for line in sys.stdin:
    message = json.loads(line)
    if "id" in message:
        paths = (message.get("params") or {}).get("paths", [])
        print(json.dumps({"id": message["id"], "result": {"read": [read(path) for path in paths]}}), flush=True)
"""


@pytest.fixture
def install(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A local install, as `python -m conauth` sees it: the working directory is on sys.path."""
    root = tmp_path / "install"
    (root / "data").mkdir(parents=True)
    (root / ".env").write_text("secret")
    (root / "data" / "conauth.db").write_text("secret")
    (root / "server.py").write_text(READER)
    monkeypatch.chdir(root)
    monkeypatch.syspath_prepend(str(root))
    return root


@pytest.mark.skipif(not landlock_abi(), reason="landlock is unavailable")
async def test_child_cannot_read_conauth_files(install: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Keep the same user, so file permissions alone would allow every read.
    monkeypatch.setattr("conauth.mcp.stdio._mcp_ids", lambda: None)
    upstream = StdioUpstream("reader", McpServerConfig(command=sys.executable, args=[str(install / "server.py")]))
    await upstream.start()
    try:
        assert upstream.status == "running", upstream.last_error
        paths = [str(install / name) for name in (".env", "data/conauth.db", "server.py")]
        answer = await upstream.request("tools/call", {"paths": paths})
        assert answer["result"]["read"] == ["PermissionError", "PermissionError", READER]
    finally:
        await upstream.stop()


def test_system_directory_that_holds_conauth_is_opened_in_part(
    install: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    neighbour = install.parent / "runtime"
    neighbour.mkdir()
    monkeypatch.setattr("conauth.mcp.stdio._SYSTEM_PATHS", (str(install.parent),))
    access = child_access(McpServerConfig(command="server"), "/work")
    assert str(neighbour) in access.read
    assert {str(install), str(install.parent)} <= set(access.names_only)
    assert not {str(install), str(install.parent)} & set(access.read)


def test_missing_landlock_is_reported(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    import asyncio

    monkeypatch.setattr("conauth.mcp.stdio.landlock_abi", lambda: 0)

    async def run() -> None:
        upstream = StdioUpstream("demo", McpServerConfig(command=sys.executable, args=["-m", "conauth.demo_mcp"]))
        await upstream.start()
        await upstream.stop()

    asyncio.run(run())
    assert "landlock is unavailable" in caplog.text


def test_generated_env_file_is_private(tmp_path: Path) -> None:
    (tmp_path / "scripts").mkdir()
    shutil.copy(REPO / "scripts" / "generate-env.sh", tmp_path / "scripts")
    shutil.copy(REPO / ".env.example", tmp_path)
    env_file = tmp_path / ".env"
    for _ in range(2):
        subprocess.run(["sh", str(tmp_path / "scripts" / "generate-env.sh")], check=True, capture_output=True)
        assert stat.S_IMODE(env_file.stat().st_mode) == 0o600
        # An existing file from an older version is corrected too.
        env_file.chmod(0o644)
    assert "CONAUTH_SECRET_KEY=" in env_file.read_text()
