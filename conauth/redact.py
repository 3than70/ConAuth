"""Redact secrets from logs and client-facing error text."""

from __future__ import annotations

import re

_SECRETISH = re.compile(
    r"(?i)(bearer\s+[a-z0-9._\-+/=]+|"
    r"(?:password|secret|token|authorization|api[_-]?key)\s*[:=]\s*\S+|"
    r"conauth_(?:admin_password|secret_key|static_token)\s*[:=]\s*\S+|"
    r"otpauth://\S+)"
)
MAX_LOG_CHARS = 200
MAX_TOOL_NAME = 128


def redact_text(value: str, limit: int = MAX_LOG_CHARS) -> str:
    text = _SECRETISH.sub("[redacted]", value or "")
    if len(text) > limit:
        return text[:limit] + "…"
    return text


def cap_tool_name(value: str) -> str:
    name = (value or "").strip()
    if len(name) > MAX_TOOL_NAME:
        return name[:MAX_TOOL_NAME]
    return name
