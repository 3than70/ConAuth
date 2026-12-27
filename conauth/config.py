"""Declarative conauth.yaml loader."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, model_validator

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def expand_env(value: str) -> str:
    def replacer(match: re.Match[str]) -> str:
        return os.environ.get(match.group(1), "")

    return _ENV_PATTERN.sub(replacer, value)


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
        self.env = {key: expand_env(val) for key, val in self.env.items()}
        self.headers = {key: expand_env(val) for key, val in self.headers.items()}
        return self


class AppConfig(BaseModel):
    mcp_servers: dict[str, McpServerConfig] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def accept_servers_alias(cls, data: Any) -> Any:
        if isinstance(data, dict) and "mcp_servers" not in data and "servers" in data:
            data = {**data, "mcp_servers": data["servers"]}
        return data


def load_config(path: Path) -> AppConfig:
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError("conauth.yaml must be a mapping")
    return AppConfig.model_validate(raw)
