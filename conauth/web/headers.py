"""Security headers for HTML pages and OAuth redirects."""

from __future__ import annotations

from urllib.parse import urlparse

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


def consent_csp(redirect_uri: str) -> str:
    """Allow the consent form to redirect to the validated client callback origin.

    Chrome applies form-action to the redirect that follows POST /authorize.
    """
    parsed = urlparse(redirect_uri)
    if parsed.scheme and parsed.netloc:
        origin = f"{parsed.scheme}://{parsed.netloc}"
        return CSP.replace("form-action 'self'", f"form-action 'self' {origin}")
    return CSP

HTML_PREFIXES = ("/", "/login", "/login/totp", "/authorize", "/admin", "/logout")


def apply_security_headers(request: Request, response: Response) -> None:
    path = request.url.path
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if _needs_frame_protection(path, response):
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers["X-Frame-Options"] = "DENY"


def _needs_frame_protection(path: str, response: Response) -> bool:
    content_type = response.headers.get("content-type", "")
    if "text/html" in content_type:
        return True
    if path in {"/", "/authorize", "/admin", "/login", "/login/totp", "/logout"} or path.startswith("/admin"):
        return True
    if response.status_code in {301, 302, 303, 307, 308} and (
        path.startswith("/authorize")
        or path.startswith("/login")
        or path.startswith("/admin")
        or path == "/logout"
    ):
        return True
    return False
