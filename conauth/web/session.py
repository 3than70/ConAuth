"""Server-side admin sessions with a signed HttpOnly cookie."""

from __future__ import annotations

from datetime import timedelta

from fastapi import Request, Response
from itsdangerous import BadSignature, URLSafeTimedSerializer
from sqlalchemy import update

from conauth.crypto import hash_token, new_token
from conauth.db import AdminSession, session_scope, utcnow
from conauth.settings import Settings

COOKIE_NAME = "conauth_admin"
PENDING_COOKIE_NAME = "conauth_login_pending"
MAX_AGE = 60 * 60 * 12
PENDING_MAX_AGE = 5 * 60


def _password_bound(settings: Settings, salt: str) -> URLSafeTimedSerializer:
    """The password is part of the signing key, so changing it ends every session."""
    return URLSafeTimedSerializer(settings.secret_key, salt=f"{salt}:{hash_token(settings.admin_password)}")


def _serializer(settings: Settings) -> URLSafeTimedSerializer:
    return _password_bound(settings, "conauth-admin")


def _pending_serializer(settings: Settings) -> URLSafeTimedSerializer:
    return _password_bound(settings, "conauth-login-pending")


def _aware(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=utcnow().tzinfo)
    return value


def _session_id_from_cookie(request: Request) -> str | None:
    settings: Settings = request.app.state.settings
    cookie = request.cookies.get(COOKIE_NAME)
    if not cookie:
        return None
    try:
        data = _serializer(settings).loads(cookie, max_age=MAX_AGE)
    except BadSignature:
        return None
    if not isinstance(data, dict):
        return None
    session_id = data.get("sid")
    if not isinstance(session_id, str) or not session_id:
        return None
    return session_id


def is_admin_authenticated(request: Request) -> bool:
    session_id = _session_id_from_cookie(request)
    if not session_id:
        return False
    now = utcnow()
    with session_scope() as session:
        row = session.get(AdminSession, hash_token(session_id))
        if row is None or row.revoked_at is not None:
            return False
        if _aware(row.expires_at) <= now:
            return False
        return True


def create_admin_session(response: Response, settings: Settings, request: Request | None = None) -> None:
    if request is not None:
        revoke_admin_session(request)
    session_id = new_token(24)
    now = utcnow()
    with session_scope() as session:
        session.add(
            AdminSession(
                session_id_hash=hash_token(session_id),
                created_at=now,
                expires_at=now + timedelta(seconds=MAX_AGE),
            )
        )
    value = _serializer(settings).dumps({"sid": session_id})
    response.set_cookie(
        COOKIE_NAME,
        value,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=MAX_AGE,
        path="/",
    )


def revoke_admin_session(request: Request) -> None:
    session_id = _session_id_from_cookie(request)
    if not session_id:
        return
    now = utcnow()
    with session_scope() as session:
        row = session.get(AdminSession, hash_token(session_id))
        if row is not None and row.revoked_at is None:
            row.revoked_at = now


def revoke_other_admin_sessions(request: Request) -> None:
    current = _session_id_from_cookie(request)
    with session_scope() as session:
        session.execute(
            update(AdminSession)
            .where(
                AdminSession.revoked_at.is_(None),
                AdminSession.session_id_hash != (hash_token(current) if current else ""),
            )
            .values(revoked_at=utcnow())
        )


def clear_admin_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE_NAME, path="/")


def create_pending_login(response: Response, settings: Settings, next_value: str) -> None:
    value = _pending_serializer(settings).dumps({"next": next_value})
    response.set_cookie(
        PENDING_COOKIE_NAME,
        value,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=PENDING_MAX_AGE,
        path="/",
    )


def pending_login_next(request: Request) -> str | None:
    settings: Settings = request.app.state.settings
    cookie = request.cookies.get(PENDING_COOKIE_NAME)
    if not cookie:
        return None
    try:
        data = _pending_serializer(settings).loads(cookie, max_age=PENDING_MAX_AGE)
    except BadSignature:
        return None
    if not isinstance(data, dict):
        return None
    next_value = data.get("next")
    if not isinstance(next_value, str) or not next_value:
        return None
    return next_value


def clear_pending_login(response: Response) -> None:
    response.delete_cookie(PENDING_COOKIE_NAME, path="/")
