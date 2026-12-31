"""Lifecycle manager for configured MCP upstreams."""

from __future__ import annotations

import json
import logging
from typing import Any

from conauth.config import AppConfig, McpServerConfig
from conauth.mcp.http import HttpUpstream
from conauth.mcp.stdio import StdioUpstream

logger = logging.getLogger("conauth.mcp")

Upstream = StdioUpstream | HttpUpstream


class McpManager:
    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.upstreams: dict[str, Upstream] = {}
        # (server, client session, client request id) -> id of the same request on the shared upstream
        self._running: dict[tuple[str, str, str], int] = {}

    async def start(self) -> None:
        for server_id, server in self.config.mcp_servers.items():
            upstream = self._build(server_id, server)
            self.upstreams[server_id] = upstream
            await upstream.start()
            logger.info("MCP server %s status=%s", server_id, upstream.status)

    async def stop(self) -> None:
        for upstream in self.upstreams.values():
            await upstream.stop()
        self.upstreams.clear()

    def get(self, server_id: str) -> Upstream | None:
        return self.upstreams.get(server_id)

    def list_status(self) -> list[dict[str, Any]]:
        rows = []
        for server_id, upstream in self.upstreams.items():
            cfg = self.config.mcp_servers[server_id]
            rows.append(
                {
                    "id": server_id,
                    "transport": cfg.transport,
                    "status": upstream.status,
                    "last_error": upstream.last_error,
                    "tools": upstream.tools,
                    "server_info": upstream.server_info,
                    "endpoint": f"/mcp/{server_id}",
                }
            )
        return rows

    async def refresh_tools(self, server_id: str) -> list[dict[str, Any]]:
        upstream = self.get(server_id)
        if upstream is None:
            return []
        try:
            listed = await upstream.request("tools/list", {})
            upstream.tools = (listed.get("result") or {}).get("tools") or []
        except Exception:  # noqa: BLE001
            upstream.last_error = "tools refresh failed"
        return upstream.tools

    async def forward(
        self, server_id: str, message: dict[str, Any], session_id: str | None = None
    ) -> dict[str, Any] | None:
        """Send one client message upstream. session_id is the client's own session with ConAuth."""
        upstream = self.get(server_id)
        if upstream is None:
            raise KeyError(server_id)
        method = message.get("method")
        if method is None:
            return None
        if method not in {
            "initialize",
            "notifications/initialized",
            "notifications/cancelled",
            "ping",
            "tools/list",
            "tools/call",
        }:
            if "id" in message:
                return {
                    "jsonrpc": "2.0",
                    "id": message.get("id"),
                    "error": {"code": -32601, "message": "Method not found"},
                }
            return None
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        if "id" not in message:
            if method == "notifications/cancelled":
                # Clients pick their own ids, so the same number can be another client's request.
                upstream_id = self._running.get(self._request_key(server_id, session_id, params.get("requestId")))
                if upstream_id is None:
                    return None
                params = {**params, "requestId": upstream_id}
            await upstream.notify(method, params)
            return None
        key = self._request_key(server_id, session_id, message["id"])
        sent: list[int] = []

        def remember(upstream_id: int) -> None:
            sent.append(upstream_id)
            self._running[key] = upstream_id

        try:
            response = await upstream.request(method, params, remember)
        finally:
            if sent and self._running.get(key) == sent[-1]:
                del self._running[key]
        return {**response, "id": message["id"]}

    @staticmethod
    def _request_key(server_id: str, session_id: str | None, request_id: Any) -> tuple[str, str, str]:
        return server_id, session_id or "", json.dumps(request_id)

    def _build(self, server_id: str, server: McpServerConfig) -> Upstream:
        if server.transport == "http":
            return HttpUpstream(server_id, server)
        return StdioUpstream(server_id, server)
