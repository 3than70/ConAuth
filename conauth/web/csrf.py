"""CSRF tokens and Origin/Referer checks for cookie-authenticated POSTs."""

from __future__ import annotations

from urllib.parse import urlparse

from fastapi import Request
from fastapi.responses import Response

from conauth.crypto import constant_time_equals, new_token
from conauth.settings import Settings

CSRF_COOKIE = "conauth_csrf"
CSRF_FIELD = "csrf_token"


def ensure_csrf_token(request: Request) -> str:
    existing = getattr(request.state, "csrf_token", None)
    if existing:
        return existing
    cookie = request.cookies.get(CSRF_COOKIE) or ""
    token = cookie if cookie else new_token(24)
    request.state.csrf_token = token
    request.state.csrf_cookie_missing = not cookie
    return token


def attach_csrf_cookie(request: Request, response: Response, settings: Settings) -> None:
    token = ensure_csrf_token(request)
    if getattr(request.state, "csrf_cookie_missing", False) or request.cookies.get(CSRF_COOKIE) != token:
        response.set_cookie(
            CSRF_COOKIE,
            token,
            httponly=True,
            samesite="lax",
            secure=settings.cookie_secure,
            max_age=60 * 60 * 12,
            path="/",
        )


def origin_matches_public_url(request: Request, settings: Settings) -> bool:
    public = urlparse(settings.public_url)
    origin = (request.headers.get("origin") or "").strip()
    if origin:
        parsed = urlparse(origin)
        return parsed.scheme == public.scheme and parsed.netloc == public.netloc
    referer = (request.headers.get("referer") or "").strip()
    if referer:
        parsed = urlparse(referer)
        return parsed.scheme == public.scheme and parsed.netloc == public.netloc
    return False


def csrf_token_matches(request: Request, submitted: str) -> bool:
    cookie = request.cookies.get(CSRF_COOKIE) or ""
    expected = getattr(request.state, "csrf_token", "") or cookie
    if not submitted or not cookie or not expected:
        return False
    return constant_time_equals(submitted, cookie) and constant_time_equals(submitted, expected)


def validate_browser_post(request: Request, submitted: str) -> bool:
    settings: Settings = request.app.state.settings
    if not origin_matches_public_url(request, settings):
        return False
    return csrf_token_matches(request, submitted)


def safe_login_next(value: str) -> str:
    if not value or not value.startswith("/") or value.startswith("//") or value.startswith("/\\"):
        return "/admin"
    path, _, _query = value.partition("?")
    if "\\" in path or "://" in path:
        return "/admin"
    if path not in {"/admin", "/authorize"}:
        return "/admin"
    return value
