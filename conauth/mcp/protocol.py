"""JSON-RPC helpers and Streamable HTTP response parsing."""

from __future__ import annotations

import json
from typing import Any

SUPPORTED_PROTOCOL_VERSIONS = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
DEFAULT_PROTOCOL_VERSION = "2025-03-26"


def jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def is_notification(message: dict[str, Any]) -> bool:
    return "method" in message and "id" not in message


def is_request(message: dict[str, Any]) -> bool:
    return "method" in message and "id" in message


def is_response(message: dict[str, Any]) -> bool:
    return "id" in message and ("result" in message or "error" in message) and "method" not in message


def parse_sse_json(body: str) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    data_lines: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.rstrip("\r")
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip())
        elif line == "":
            if data_lines:
                payload = "\n".join(data_lines).strip()
                data_lines = []
                if payload:
                    parsed = json.loads(payload)
                    if isinstance(parsed, list):
                        messages.extend(item for item in parsed if isinstance(item, dict))
                    elif isinstance(parsed, dict):
                        messages.append(parsed)
    if data_lines:
        payload = "\n".join(data_lines).strip()
        if payload:
            parsed = json.loads(payload)
            if isinstance(parsed, list):
                messages.extend(item for item in parsed if isinstance(item, dict))
            elif isinstance(parsed, dict):
                messages.append(parsed)
    return messages


def negotiate_protocol(requested: str | None) -> str:
    if requested in SUPPORTED_PROTOCOL_VERSIONS:
        return requested
    return DEFAULT_PROTOCOL_VERSION
