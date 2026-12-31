"""Admin dashboard routes."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select, update

from conauth.crypto import constant_time_equals
from conauth.db import (
    AccessToken,
    AuditEvent,
    AuthorizationCode,
    OAuthClient,
    RefreshToken,
    session_scope,
    utcnow,
)
from conauth.oauth.helpers import client_public_dict
from conauth.oauth.routes import expire_unused_clients, revoke_refresh_family
from conauth.ratelimit import client_ip
from conauth.totp import (
    cancel_totp_enrollment,
    confirm_totp_enrollment,
    disable_totp,
    format_totp_secret,
    otpauth_qr_data_uri,
    otpauth_uri,
    pending_enrollment_secret,
    start_totp_enrollment,
    totp_is_enabled,
    totp_status,
)
from conauth.web.csrf import CSRF_FIELD, ensure_csrf_token, validate_browser_post
from conauth.web.session import is_admin_authenticated, pending_login_next, revoke_other_admin_sessions

router = APIRouter()


def _require_admin(request: Request) -> HTMLResponse | RedirectResponse | None:
    if is_admin_authenticated(request):
        return None
    if totp_is_enabled() and pending_login_next(request) is not None:
        return RedirectResponse("/login/totp", status_code=303)
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "login.html",
        {
            "title": "Admin sign in",
            "next": "/admin",
            "error": None,
            "csrf_token": ensure_csrf_token(request),
        },
    )


def _admin_redirect() -> RedirectResponse:
    return RedirectResponse("/admin", status_code=303)


def _enroll_page(request: Request, secret: str, error: str | None = None, status: int = 200) -> HTMLResponse:
    return request.app.state.templates.TemplateResponse(
        request,
        "totp_enroll.html",
        {
            "title": "Enable two-factor authentication",
            "secret": format_totp_secret(secret),
            "otpauth_uri": otpauth_uri(secret),
            "qr_data_uri": otpauth_qr_data_uri(otpauth_uri(secret)),
            "error": error,
            "csrf_token": ensure_csrf_token(request),
        },
        status_code=status,
    )


def _active_connections(session) -> list[dict[str, str]]:
    """One row per approval that still gives access, including clients that can only refresh."""
    now = utcnow()
    connections: dict[str, dict[str, str]] = {}
    # Refresh tokens come first: they show how long the client can really stay connected.
    for model in (RefreshToken, AccessToken):
        rows = session.scalars(
            select(model).where(model.revoked_at.is_(None), model.expires_at > now).order_by(model.created_at.desc())
        )
        for row in rows:
            family = row.family_id if isinstance(row, RefreshToken) else row.refresh_family
            connections.setdefault(
                family or row.token_hash,
                {
                    "token_hash": row.token_hash,
                    "client_id": row.client_id,
                    "resource": row.resource,
                    "created_at": row.created_at.isoformat(),
                    "expires_at": row.expires_at.isoformat(timespec="minutes"),
                },
            )
    return sorted(connections.values(), key=lambda item: item["created_at"], reverse=True)


async def _admin_dashboard(request: Request, error: str | None = None) -> HTMLResponse:
    expire_unused_clients(request.app.state.settings)
    manager = request.app.state.manager
    for server_id in list(manager.upstreams):
        await manager.refresh_tools(server_id)
    servers = manager.list_status()
    with session_scope() as session:
        clients = [
            client_public_dict(row)
            for row in session.scalars(select(OAuthClient).order_by(OAuthClient.created_at.desc()))
        ]
        sessions = _active_connections(session)
        events = session.scalars(
            select(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(100)
        ).all()
        audit = [
            {
                "created_at": event.created_at.isoformat() if event.created_at else "",
                "client_id": event.client_id,
                "server_id": event.server_id,
                "tool": event.tool or event.method,
                "latency_ms": round(event.latency_ms, 1),
                "status": event.status,
            }
            for event in events
        ]
    settings = request.app.state.settings
    return request.app.state.templates.TemplateResponse(
        request,
        "admin.html",
        {
            "title": "ConAuth admin",
            "servers": servers,
            "clients": clients,
            "sessions": sessions,
            "audit": audit,
            "public_url": settings.public_url,
            "csrf_token": ensure_csrf_token(request),
            "totp": totp_status(),
            "error": error,
        },
    )


@router.get("/admin", response_model=None)
async def admin_home(request: Request) -> HTMLResponse | RedirectResponse:
    denied = _require_admin(request)
    if denied:
        return denied
    return await _admin_dashboard(request)


@router.post("/admin/totp/start", response_model=None)
async def totp_start(request: Request) -> HTMLResponse | RedirectResponse:
    if not is_admin_authenticated(request):
        return _admin_redirect()
    form = await request.form()
    if not validate_browser_post(request, str(form.get(CSRF_FIELD) or "")):
        return _admin_redirect()
    started = start_totp_enrollment(request.app.state.settings.secret_key)
    if started is None:
        return _admin_redirect()
    secret, _uri = started
    return _enroll_page(request, secret)


@router.get("/admin/totp", response_model=None)
async def totp_enroll_get(request: Request) -> HTMLResponse | RedirectResponse:
    denied = _require_admin(request)
    if denied:
        return denied
    secret = pending_enrollment_secret(request.app.state.settings.secret_key)
    if secret is None:
        return _admin_redirect()
    return _enroll_page(request, secret)


@router.post("/admin/totp/confirm", response_model=None)
async def totp_confirm(request: Request) -> HTMLResponse | RedirectResponse:
    if not is_admin_authenticated(request):
        return _admin_redirect()
    form = await request.form()
    if not validate_browser_post(request, str(form.get(CSRF_FIELD) or "")):
        return _admin_redirect()
    settings = request.app.state.settings
    secret = pending_enrollment_secret(settings.secret_key)
    if secret is None:
        return _admin_redirect()
    guard = request.app.state.totp_guard
    ip = client_ip(request)
    retry_after = guard.retry_after(ip)
    if retry_after is not None:
        response = _enroll_page(request, secret, "Too many attempts", 429)
        response.headers["Retry-After"] = str(retry_after)
        return response
    guard.record_attempt(ip)
    delay = guard.failure_delay(ip)
    if delay:
        import asyncio

        await asyncio.sleep(delay)
    recovery_codes = confirm_totp_enrollment(settings.secret_key, str(form.get("code") or ""))
    if recovery_codes is None:
        guard.record_failure(ip)
        locked = guard.lockout_retry_after(ip)
        status = 429 if locked is not None else 401
        error = "Too many attempts" if locked is not None else "Invalid authentication code"
        response = _enroll_page(request, secret, error, status)
        if locked is not None:
            response.headers["Retry-After"] = str(locked)
        return response
    guard.record_success(ip)
    return request.app.state.templates.TemplateResponse(
        request,
        "totp_recovery.html",
        {
            "title": "Recovery codes",
            "recovery_codes": recovery_codes,
            "csrf_token": ensure_csrf_token(request),
        },
    )


@router.post("/admin/totp/cancel")
async def totp_cancel(request: Request) -> RedirectResponse:
    if not is_admin_authenticated(request):
        return _admin_redirect()
    form = await request.form()
    if not validate_browser_post(request, str(form.get(CSRF_FIELD) or "")):
        return _admin_redirect()
    cancel_totp_enrollment()
    return _admin_redirect()


@router.post("/admin/totp/disable", response_model=None)
async def totp_disable(request: Request) -> HTMLResponse | RedirectResponse:
    if not is_admin_authenticated(request):
        return _admin_redirect()
    form = await request.form()
    if not validate_browser_post(request, str(form.get(CSRF_FIELD) or "")):
        return _admin_redirect()
    settings = request.app.state.settings
    password = str(form.get("password") or "")
    code = str(form.get("code") or "")
    guard = request.app.state.totp_guard
    ip = client_ip(request)
    retry_after = guard.retry_after(ip)
    if retry_after is not None:
        response = await _admin_dashboard(request, error="Too many attempts")
        response.headers["Retry-After"] = str(retry_after)
        response.status_code = 429
        return response
    guard.record_attempt(ip)
    password_ok = constant_time_equals(password, settings.admin_password)
    if not password_ok or not disable_totp(settings.secret_key, code):
        guard.record_failure(ip)
        locked = guard.lockout_retry_after(ip)
        error = "Too many attempts" if locked is not None else "Could not disable two-factor authentication"
        response = await _admin_dashboard(request, error=error)
        if locked is not None:
            response.headers["Retry-After"] = str(locked)
            response.status_code = 429
        else:
            response.status_code = 401
        return response
    guard.record_success(ip)
    return _admin_redirect()


@router.post("/admin/clients/revoke")
async def revoke_client(request: Request) -> RedirectResponse:
    if not is_admin_authenticated(request):
        return RedirectResponse("/admin", status_code=303)
    form = await request.form()
    if not validate_browser_post(request, str(form.get(CSRF_FIELD) or "")):
        return RedirectResponse("/admin", status_code=303)
    client_id = str(form.get("client_id") or "")
    now = utcnow()
    with session_scope() as session:
        client = session.get(OAuthClient, client_id)
        if client:
            client.revoked_at = now
        session.execute(
            update(AuthorizationCode)
            .where(AuthorizationCode.client_id == client_id, AuthorizationCode.used_at.is_(None))
            .values(used_at=now)
        )
        for row in session.scalars(select(AccessToken).where(AccessToken.client_id == client_id)):
            row.revoked_at = now
        for row in session.scalars(select(RefreshToken).where(RefreshToken.client_id == client_id)):
            row.revoked_at = now
    return RedirectResponse("/admin", status_code=303)


@router.post("/admin/sessions/{token_hash}/revoke")
async def revoke_session(request: Request, token_hash: str) -> RedirectResponse:
    if not is_admin_authenticated(request):
        return RedirectResponse("/admin", status_code=303)
    form = await request.form()
    if not validate_browser_post(request, str(form.get(CSRF_FIELD) or "")):
        return RedirectResponse("/admin", status_code=303)
    now = utcnow()
    with session_scope() as session:
        token = session.get(AccessToken, token_hash)
        if token:
            token.revoked_at = now
            revoke_refresh_family(session, token.refresh_family, now)
        refresh = session.get(RefreshToken, token_hash)
        if refresh:
            revoke_refresh_family(session, refresh.family_id, now)
    return RedirectResponse("/admin", status_code=303)


@router.post("/admin/disconnect-all")
async def disconnect_all(request: Request) -> RedirectResponse:
    if not is_admin_authenticated(request):
        return _admin_redirect()
    form = await request.form()
    if not validate_browser_post(request, str(form.get(CSRF_FIELD) or "")):
        return _admin_redirect()
    now = utcnow()
    with session_scope() as session:
        for model in (AccessToken, RefreshToken):
            session.execute(update(model).where(model.revoked_at.is_(None)).values(revoked_at=now))
        session.execute(update(AuthorizationCode).where(AuthorizationCode.used_at.is_(None)).values(used_at=now))
    revoke_other_admin_sessions(request)
    return _admin_redirect()
