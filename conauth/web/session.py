"""Signed admin session cookies."""

from __future__ import annotations

from fastapi import Request, Response
from itsdangerous import BadSignature, URLSafeTimedSerializer

from conauth.settings import Settings

COOKIE_NAME = "conauth_admin"
MAX_AGE = 60 * 60 * 12


def _serializer(settings: Settings) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(settings.secret_key, salt="conauth-admin")


def is_admin_authenticated(request: Request) -> bool:
    settings: Settings = request.app.state.settings
    cookie = request.cookies.get(COOKIE_NAME)
    if not cookie:
        return False
    try:
        data = _serializer(settings).loads(cookie, max_age=MAX_AGE)
    except BadSignature:
        return False
    return data == {"role": "admin"}


def set_admin_cookie(response: Response, settings: Settings) -> None:
    value = _serializer(settings).dumps({"role": "admin"})
    response.set_cookie(
        COOKIE_NAME,
        value,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=MAX_AGE,
        path="/",
    )


def clear_admin_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE_NAME, path="/")
