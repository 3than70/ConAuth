"""Declarative conauth.yaml loader."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, Field, ValidationError, model_validator

from conauth.settings import CONAUTH_SECRET_ENV_NAMES

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


class ConfigError(ValueError):
    pass


def expand_env(value: str, *, allow_secret_expansion: bool = False) -> str:
    def replacer(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in os.environ:
            raise ConfigError(f"Missing environment variable {name} in config expansion")
        if name in CONAUTH_SECRET_ENV_NAMES and not allow_secret_expansion:
            raise ConfigError(
                f"Refusing to expand {name} into MCP env or headers "
                "unless CONAUTH_ALLOW_SECRET_EXPANSION=true"
            )
        return os.environ[name]

    return _ENV_PATTERN.sub(replacer, value)


def validate_http_upstream_url(url: str) -> None:
    if not url or url != url.strip() or "\\" in url or any(ch.isspace() for ch in url):
        raise ConfigError("HTTP MCP url is not canonical")
    parsed = urlparse(url)
    if parsed.username or parsed.password or parsed.fragment:
        raise ConfigError("HTTP MCP url must not contain credentials or a fragment")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ConfigError("HTTP MCP url is missing a host")
    if parsed.scheme == "https":
        return
    if parsed.scheme == "http" and host in LOOPBACK_HOSTS:
        return
    raise ConfigError("HTTP MCP urls must use HTTPS, or HTTP only on loopback")


class StdioServerConfig(BaseModel):
    transport: Literal["stdio"] = "stdio"
    command: str
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    cwd: str | None = None


class HttpServerConfig(BaseModel):
    transport: Literal["http"] = "http"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)


class McpServerConfig(BaseModel):
    transport: Literal["stdio", "http"] | None = None
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    cwd: str | None = None
    url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def infer_transport(self) -> McpServerConfig:
        if self.transport is None:
            if self.command:
                self.transport = "stdio"
            elif self.url:
                self.transport = "http"
            else:
                raise ValueError("MCP server needs either command (stdio) or url (http)")
        if self.transport == "stdio" and not self.command:
            raise ValueError("stdio MCP servers require command")
        if self.transport == "http" and not self.url:
            raise ValueError("http MCP servers require url")
        allow_secrets = _allow_secret_expansion()
        self.env = {key: expand_env(val, allow_secret_expansion=allow_secrets) for key, val in self.env.items()}
        self.headers = {
            key: expand_env(val, allow_secret_expansion=allow_secrets) for key, val in self.headers.items()
        }
        if self.transport == "http" and self.url:
            validate_http_upstream_url(self.url)
        return self


class AppConfig(BaseModel):
    mcp_servers: dict[str, McpServerConfig] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def accept_servers_alias(cls, data: Any) -> Any:
        if isinstance(data, dict) and "mcp_servers" not in data and "servers" in data:
            data = {**data, "mcp_servers": data["servers"]}
        return data


def _allow_secret_expansion() -> bool:
    return os.environ.get("CONAUTH_ALLOW_SECRET_EXPANSION", "").strip().lower() in {"1", "true", "yes"}


def load_config(path: Path) -> AppConfig:
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError("conauth.yaml must be a mapping")
    try:
        return AppConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(str(exc)) from exc
