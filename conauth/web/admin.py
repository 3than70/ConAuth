"""Admin dashboard routes."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select

from conauth.db import AccessToken, AuditEvent, OAuthClient, RefreshToken, session_scope, utcnow
from conauth.oauth.helpers import client_public_dict
from conauth.oauth.routes import expire_unused_clients, revoke_refresh_family
from conauth.web.csrf import CSRF_FIELD, ensure_csrf_token, validate_browser_post
from conauth.web.session import is_admin_authenticated

router = APIRouter()


def _require_admin(request: Request) -> HTMLResponse | None:
    if is_admin_authenticated(request):
        return None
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


@router.get("/admin", response_class=HTMLResponse)
async def admin_home(request: Request) -> HTMLResponse:
    denied = _require_admin(request)
    if denied:
        return denied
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
        tokens = session.scalars(
            select(AccessToken)
            .where(AccessToken.revoked_at.is_(None))
            .order_by(AccessToken.created_at.desc())
        ).all()
        now = utcnow()
        sessions = []
        for row in tokens:
            expires = row.expires_at
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=now.tzinfo)
            if expires <= now:
                continue
            sessions.append(
                {
                    "token_hash": row.token_hash,
                    "client_id": row.client_id,
                    "resource": row.resource,
                    "scope": row.scope,
                    "created_at": row.created_at.isoformat() if row.created_at else "",
                    "expires_at": row.expires_at.isoformat() if row.expires_at else "",
                    "family": row.refresh_family or "",
                }
            )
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
        },
    )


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
    return RedirectResponse("/admin", status_code=303)
