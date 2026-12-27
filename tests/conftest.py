from __future__ import annotations

import sys
from pathlib import Path

import pytest
from conauth.app import create_app
from conauth.oauth.cimd import reset_cimd_limiter
from conauth.settings import Settings, reset_settings
from fastapi.testclient import TestClient

TEST_ADMIN_PASSWORD = "test-admin-password"
TEST_SECRET_KEY = "test-secret-key-please-change-now"
TEST_STATIC_TOKEN = "static-test-token-please-do-not-use"


@pytest.fixture
def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    config_path = tmp_path / "conauth.yaml"
    config_path.write_text(
        "\n".join(
            [
                "mcp_servers:",
                "  demo:",
                f"    command: {sys.executable}",
                '    args: ["-m", "conauth.demo_mcp"]',
                "  other:",
                f"    command: {sys.executable}",
                '    args: ["-m", "conauth.demo_mcp"]',
            ]
        ),
        encoding="utf-8",
    )
    db_path = tmp_path / "conauth.db"
    monkeypatch.setenv("CONAUTH_PUBLIC_URL", "http://testserver")
    monkeypatch.setenv("CONAUTH_ADMIN_PASSWORD", TEST_ADMIN_PASSWORD)
    monkeypatch.setenv("CONAUTH_SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.setenv("CONAUTH_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("CONAUTH_CONFIG", str(config_path))
    monkeypatch.setenv("CONAUTH_STATIC_TOKEN", TEST_STATIC_TOKEN)
    monkeypatch.setenv("CONAUTH_STATIC_TOKEN_SERVERS", "demo")
    monkeypatch.setenv("CONAUTH_NON_PRODUCTION", "true")
    monkeypatch.setenv("CONAUTH_CIMD_ALLOW_HTTP", "true")
    monkeypatch.setenv("CONAUTH_CIMD_ALLOW_PRIVATE", "true")
    monkeypatch.setenv("CONAUTH_LOGIN_DELAY_BASE", "0")
    reset_settings()
    reset_cimd_limiter()
    return Settings()


@pytest.fixture
def client(settings: Settings) -> TestClient:
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client
