"""HTTP MCP upstream client (Streamable HTTP or JSON)."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable
from typing import Any

import httpx

from conauth.config import McpServerConfig
from conauth.mcp.protocol import parse_sse_json
from conauth.redact import redact_text

logger = logging.getLogger("conauth.http")


CLIENT_INFO = {"name": "conauth", "version": "1.0.0"}


class SessionLostError(RuntimeError):
    """The upstream refused the request because it no longer knows our session."""


class AlreadyInitializedError(RuntimeError):
    """The upstream session is alive and refuses a second initialize."""


def _session_lost(response: httpx.Response) -> bool:
    # The MCP spec requires 404. Servers built on the official TypeScript SDK answer 400 instead.
    if response.status_code == 404:
        return True
    if response.status_code != 400:
        return False
    text = response.text.lower()
    return "session" in text or "not initialized" in text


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
        self._init_result: dict[str, Any] = {}
        self._connect_lock = asyncio.Lock()

    async def start(self) -> None:
        self._client = httpx.AsyncClient(timeout=30.0, follow_redirects=False)
        try:
            await self._connect(None)
            listed = await self.request("tools/list", {})
            self.tools = (listed.get("result") or {}).get("tools") or []
        except Exception as exc:  # noqa: BLE001
            self.status = "error"
            self.last_error = "upstream failed to start"
            logger.warning("HTTP MCP %s failed to start: %s", self.server_id, redact_text(str(exc)))

    async def stop(self) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None
        self.status = "stopped"

    async def request(
        self, method: str, params: dict[str, Any] | None = None, on_id: Callable[[int], None] | None = None
    ) -> dict[str, Any]:
        """Send a request. on_id receives the id the server sees, which a cancellation must name."""
        if self._client is None:
            raise RuntimeError(f"HTTP MCP server '{self.server_id}' is not started")
        params = params or {}
        init_params = params if method == "initialize" else None
        if self._session_id is None and self.status != "running":
            connected = await self._connect(None, init_params)
            if init_params is not None and connected is not None:
                return connected
        session_id = self._session_id
        try:
            message = await self._post(self._request_payload(method, params, on_id), session_id)
        except AlreadyInitializedError:
            # Clients share one upstream session, so describe the live one.
            return {"jsonrpc": "2.0", "id": None, "result": self._init_result}
        except SessionLostError:
            connected = await self._connect(session_id, init_params)
            if init_params is not None and connected is not None:
                return connected
            message = await self._retry(self._request_payload(method, params, on_id))
        if message is None:
            raise RuntimeError("upstream returned no JSON-RPC response")
        return message

    async def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        session_id = self._session_id
        try:
            await self._post(payload, session_id, expect_response=False)
        except SessionLostError:
            await self._connect(session_id)
            await self._retry(payload, expect_response=False)

    def _request_payload(
        self, method: str, params: dict[str, Any], on_id: Callable[[int], None] | None = None
    ) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        if on_id is not None:
            on_id(req_id)
        return {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}

    def _mark_running(self) -> None:
        self.status = "running"
        self.last_error = ""

    def _mark_error(self) -> None:
        self.status = "error"
        self.last_error = "upstream unreachable"

    async def _retry(self, payload: dict[str, Any], expect_response: bool = True) -> dict[str, Any] | None:
        """Send once more on the new session. A second refusal is an upstream failure."""
        try:
            return await self._post(payload, self._session_id, expect_response)
        except SessionLostError:
            self._mark_error()
            raise

    async def _connect(
        self, stale_session: str | None, params: dict[str, Any] | None = None
    ) -> dict[str, Any] | None:
        """Open a new upstream session. Return None if a concurrent request already did."""
        async with self._connect_lock:
            if self._session_id != stale_session or (stale_session is None and self.status == "running"):
                return None
            try:
                return await self._initialize(params)
            except Exception:
                self._mark_error()
                raise

    async def _initialize(self, params: dict[str, Any] | None = None) -> dict[str, Any]:
        assert self._client is not None
        payload = self._request_payload(
            "initialize",
            params or {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": CLIENT_INFO},
        )
        response = await self._send(payload, None)
        message = self._parse(response, payload)
        result = (message or {}).get("result")
        if message is None or not isinstance(result, dict):
            raise RuntimeError("upstream refused to initialize")
        session_id = response.headers.get("mcp-session-id")
        self.protocol_version = result.get("protocolVersion") or "2025-03-26"
        await self._send({"jsonrpc": "2.0", "method": "notifications/initialized"}, session_id)
        # Publish the session only once the handshake is complete.
        self._session_id = session_id
        self._init_result = result
        self.server_info = result.get("serverInfo") or {}
        self._mark_running()
        return message

    async def _post(
        self, payload: dict[str, Any], session_id: str | None, expect_response: bool = True
    ) -> dict[str, Any] | None:
        response = await self._send(payload, session_id)
        self._mark_running()
        return self._parse(response, payload, expect_response)

    async def _send(self, payload: dict[str, Any], session_id: str | None) -> httpx.Response:
        assert self._client is not None
        assert self.config.url is not None
        try:
            response = await self._client.post(self.config.url, json=payload, headers=self._headers(session_id))
        except (httpx.NetworkError, httpx.RemoteProtocolError, httpx.ConnectTimeout):
            # A read timeout is left out: one slow tool does not mean the upstream is down.
            self._mark_error()
            raise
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
            if session_id and response.status_code == 400 and payload.get("method") == "initialize":
                if "already initialized" in response.text.lower():
                    raise AlreadyInitializedError("upstream session is already initialized")
            if session_id and _session_lost(response):
                # A 400 may quote what one client sent. Only drop the session everyone shares if it is gone.
                if response.status_code == 404 or not await self._session_alive(session_id):
                    raise SessionLostError("upstream session lost")
            if response.status_code in (502, 503):
                self._mark_error()
            raise RuntimeError("upstream request failed")
        return response

    async def _session_alive(self, session_id: str) -> bool:
        assert self._client is not None and self.config.url is not None
        headers = self._headers(session_id)
        response = await self._client.post(self.config.url, json=self._request_payload("ping", {}), headers=headers)
        return response.status_code < 400

    def _headers(self, session_id: str | None) -> dict[str, str]:
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": self.protocol_version,
            **self.config.headers,
        }
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        return headers

    def _parse(
        self, response: httpx.Response, payload: dict[str, Any], expect_response: bool = True
    ) -> dict[str, Any] | None:
        if response.status_code == 202:
            return None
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
