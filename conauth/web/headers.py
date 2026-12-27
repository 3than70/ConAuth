"""Security headers for HTML pages and OAuth redirects."""

from __future__ import annotations

from fastapi import Request
from fastapi.responses import Response

CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

HTML_PREFIXES = ("/", "/login", "/authorize", "/admin", "/logout")


def apply_security_headers(request: Request, response: Response) -> None:
    path = request.url.path
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if _needs_frame_protection(path, response):
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Frame-Options"] = "DENY"


def _needs_frame_protection(path: str, response: Response) -> bool:
    content_type = response.headers.get("content-type", "")
    if "text/html" in content_type:
        return True
    if path in {"/", "/authorize", "/admin", "/login", "/logout"} or path.startswith("/admin"):
        return True
    if response.status_code in {301, 302, 303, 307, 308} and (
        path.startswith("/authorize") or path.startswith("/login") or path.startswith("/admin") or path == "/logout"
    ):
        return True
    return False
