"""PKCE challenge and verifier format checks (RFC 7636)."""

from __future__ import annotations

import re

# Unreserved characters; S256 challenges are unpadded BASE64URL and typically 43 chars.
_PKCE_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")


def pkce_format_valid(value: str) -> bool:
    return bool(value) and _PKCE_RE.fullmatch(value) is not None
