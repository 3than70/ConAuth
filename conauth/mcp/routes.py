"""Streamable HTTP MCP endpoints secured by OAuth 2.1."""

from __future__ import annotations

import json
import time
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from conauth.crypto import constant_time_equals, new_token
from conauth.db import AuditEvent, McpSession, session_scope, utcnow
from conauth.mcp.protocol import is_notification, is_request, jsonrpc_error
from conauth.oauth.helpers import (
    extract_bearer,
    lookup_access_token,
    resource_matches,
    resource_url,
    www_authenticate,
)

router = APIRouter()


def _unauthorized(request: Request, server_id: str) -> JSONResponse:
    settings = request.app.state.settings
    return JSONResponse(
        {"error": "invalid_token", "error_description": "Bearer token required"},
        status_code=401,
        headers={"WWW-Authenticate": www_authenticate(settings, server_id)},
    )


def _origin_allowed(request: Request) -> bool:
    origin = request.headers.get("origin")
    if not origin:
        return True
    settings = request.app.state.settings
    normalized = origin.rstrip("/")
    if normalized in settings.origin_allowlist():
        return True
    public = urlparse(settings.public_url)
    parsed = urlparse(origin)
    return parsed.scheme == public.scheme and parsed.netloc == public.netloc


def _authenticate(request: Request, server_id: str) -> tuple[str, str] | JSONResponse:
    settings = request.app.state.settings
    token = extract_bearer(request)
    if not token:
        return _unauthorized(request, server_id)
    if settings.static_token and constant_time_equals(token, settings.static_token):
        allowed = settings.static_token_server_ids()
        if server_id not in allowed:
            return _unauthorized(request, server_id)
        _audit("static-token", server_id, "static_token", "", 0.0, "ok")
        return ("static-token", "static")
    with session_scope() as session:
        row = lookup_access_token(session, token)
        if row is None:
            return _unauthorized(request, server_id)
        expected = resource_url(settings, server_id)
        if not resource_matches(row.resource, expected, settings):
            return _unauthorized(request, server_id)
        return (row.client_id, row.token_hash)


def _wants_sse(request: Request) -> bool:
    accept = request.headers.get("accept", "")
    if "text/event-stream" in accept and "application/json" not in accept:
        return True
    return False


def _sse_response(payload: dict[str, Any] | list[Any], session_id: str | None) -> StreamingResponse:
    body = json.dumps(payload)

    async def events():
        yield "id: 1\ndata: \n\n"
        yield f"id: 2\ndata: {body}\n\n"

    headers = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    return StreamingResponse(events(), media_type="text/event-stream", headers=headers)


def _json_response(payload: Any, session_id: str | None, status: int = 200) -> JSONResponse:
    headers = {}
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    return JSONResponse(payload, status_code=status, headers=headers)


def _audit(
    client_id: str,
    server_id: str,
    method: str,
    tool: str,
    latency_ms: float,
    status: str,
) -> None:
    with session_scope() as session:
        session.add(
            AuditEvent(
                client_id=client_id,
                server_id=server_id,
                method=method,
                tool=tool,
                latency_ms=latency_ms,
                status=status,
            )
        )


@router.api_route("/mcp/{server_id}", methods=["POST", "GET", "DELETE"], response_model=None)
async def mcp_endpoint(server_id: str, request: Request) -> Response:
    if not _origin_allowed(request):
        return JSONResponse(
            {"jsonrpc": "2.0", "error": {"code": -32000, "message": "Invalid Origin"}},
            status_code=403,
        )
    manager = request.app.state.manager
    if manager.get(server_id) is None:
        return JSONResponse({"error": "unknown_server"}, status_code=404)

    auth = _authenticate(request, server_id)
    if isinstance(auth, JSONResponse):
        return auth
    client_id, _token_hash = auth

    if request.method == "GET":
        accept = request.headers.get("accept", "")
        if "text/event-stream" not in accept:
            return Response(status_code=405)

        async def keepalive():
            yield ": connected\n\n"

        headers = {"Cache-Control": "no-cache"}
        session_id = request.headers.get("mcp-session-id")
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        return StreamingResponse(keepalive(), media_type="text/event-stream", headers=headers)

    if request.method == "DELETE":
        session_id = request.headers.get("mcp-session-id")
        if session_id:
            with session_scope() as db:
                row = db.get(McpSession, session_id)
                if row:
                    row.closed_at = utcnow()
        return Response(status_code=204)

    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse(jsonrpc_error(None, -32700, "Parse error"), status_code=400)

    messages = body if isinstance(body, list) else [body]
    if not all(isinstance(item, dict) for item in messages):
        return JSONResponse(jsonrpc_error(None, -32600, "Invalid Request"), status_code=400)

    session_header = request.headers.get("mcp-session-id")
    only_notifications = all(is_notification(item) or not is_request(item) for item in messages)
    responses: list[dict[str, Any]] = []
    new_session_id = session_header

    for message in messages:
        method = str(message.get("method") or "")
        if is_request(message) and method != "initialize" and not session_header:
            return JSONResponse(
                jsonrpc_error(message.get("id"), -32600, "Mcp-Session-Id header required"),
                status_code=400,
            )
        if session_header and method != "initialize":
            with session_scope() as db:
                row = db.get(McpSession, session_header)
                if row is None or row.closed_at is not None or row.server_id != server_id:
                    return JSONResponse(
                        jsonrpc_error(message.get("id"), -32001, "Session not found"),
                        status_code=404,
                    )
                row.last_seen_at = utcnow()

        started = time.perf_counter()
        tool_name = ""
        if method == "tools/call":
            params = message.get("params") or {}
            if isinstance(params, dict):
                tool_name = str(params.get("name") or "")
        status = "ok"
        try:
            if method == "initialize" and is_request(message):
                new_session_id = new_token(18)
                with session_scope() as db:
                    db.add(
                        McpSession(
                            session_id=new_session_id,
                            server_id=server_id,
                            client_id=client_id,
                        )
                    )
            forwarded = await manager.forward(server_id, message)
            if forwarded is not None:
                if "error" in forwarded:
                    status = "error"
                responses.append(forwarded)
        except Exception as exc:  # noqa: BLE001
            status = "error"
            if is_request(message):
                responses.append(jsonrpc_error(message.get("id"), -32000, str(exc)))
        latency_ms = (time.perf_counter() - started) * 1000
        if method == "tools/call" or method == "tools/list":
            _audit(client_id, server_id, method, tool_name, latency_ms, status)

    if only_notifications and not responses:
        return Response(status_code=202)

    payload: Any = responses[0] if len(responses) == 1 and not isinstance(body, list) else responses
    if _wants_sse(request):
        return _sse_response(payload, new_session_id)
    return _json_response(payload, new_session_id)
