"""HTTP MCP upstream client (Streamable HTTP or JSON)."""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from conauth.config import McpServerConfig
from conauth.mcp.protocol import parse_sse_json
from conauth.redact import redact_text

logger = logging.getLogger("conauth.http")


class HttpUpstream:
    def __init__(self, server_id: str, config: McpServerConfig) -> None:
        self.server_id = server_id
        self.config = config
        self.status = "stopped"
        self.last_error = ""
        self.tools: list[dict[str, Any]] = []
        self.server_info: dict[str, Any] = {}
        self.protocol_version = "2025-03-26"
        self._session_id: str | None = None
        self._client: httpx.AsyncClient | None = None
        self._next_id = 1

    async def start(self) -> None:
        self._client = httpx.AsyncClient(timeout=30.0, follow_redirects=False)
        try:
            await self._initialize()
            listed = await self.request("tools/list", {})
            self.tools = (listed.get("result") or {}).get("tools") or []
            self.status = "running"
            self.last_error = ""
        except Exception as exc:  # noqa: BLE001
            self.status = "error"
            self.last_error = "upstream failed to start"
            logger.warning("HTTP MCP %s failed to start: %s", self.server_id, redact_text(str(exc)))

    async def stop(self) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None
        self.status = "stopped"

    async def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if self._client is None:
            raise RuntimeError(f"HTTP MCP server '{self.server_id}' is not started")
        if method != "initialize" and self._session_id is None and self.status != "running":
            await self._initialize()
        req_id = self._next_id
        self._next_id += 1
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
        message = await self._post(payload)
        if message is None:
            raise RuntimeError("upstream returned no JSON-RPC response")
        return message

    async def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        await self._post(payload, expect_response=False)

    async def _initialize(self) -> None:
        self._session_id = None
        req_id = self._next_id
        self._next_id += 1
        payload = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "conauth", "version": "1.0.0"},
            },
        }
        message = await self._post(payload)
        result = (message or {}).get("result") or {}
        self.protocol_version = result.get("protocolVersion") or "2025-03-26"
        self.server_info = result.get("serverInfo") or {}
        await self.notify("notifications/initialized")

    async def _post(
        self, payload: dict[str, Any], expect_response: bool = True
    ) -> dict[str, Any] | None:
        assert self._client is not None
        assert self.config.url is not None
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": self.protocol_version,
            **self.config.headers,
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        response = await self._client.post(self.config.url, json=payload, headers=headers)
        session_id = response.headers.get("mcp-session-id") or response.headers.get("Mcp-Session-Id")
        if session_id:
            self._session_id = session_id
        if response.status_code == 202:
            return None
        if 300 <= response.status_code < 400:
            logger.warning("HTTP MCP %s refused redirect status %s", self.server_id, response.status_code)
            raise RuntimeError("upstream request failed")
        if response.status_code >= 400:
            logger.warning(
                "HTTP MCP %s upstream HTTP %s: %s",
                self.server_id,
                response.status_code,
                redact_text(response.text),
            )
            raise RuntimeError("upstream request failed")
        content_type = response.headers.get("content-type", "")
        if "text/event-stream" in content_type:
            messages = parse_sse_json(response.text)
            for message in messages:
                if message.get("id") == payload.get("id"):
                    return message
            return messages[-1] if messages else None
        if not response.content:
            return None
        data = response.json()
        if isinstance(data, list):
            for message in data:
                if isinstance(message, dict) and message.get("id") == payload.get("id"):
                    return message
            return data[-1] if data else None
        if isinstance(data, dict):
            return data
        if expect_response:
            logger.warning("HTTP MCP %s unexpected payload: %s", self.server_id, redact_text(json.dumps(data)))
            raise RuntimeError("upstream request failed")
        return None
