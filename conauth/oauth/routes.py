"""OAuth 2.1 endpoints: discovery, DCR, authorize, token, revoke."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy import delete, func, select, update

from conauth.crypto import hash_secret, hash_token, new_token, pkce_s256
from conauth.db import (
    AccessToken,
    AuthorizationCode,
    CimdCache,
    OAuthClient,
    RefreshToken,
    session_scope,
    utcnow,
)
from conauth.oauth.cimd import (
    CimdError,
    approve_client,
    is_cimd_client_id,
    redirect_registered,
    resolve_client,
    validate_client_id_url,
)
from conauth.oauth.helpers import (
    DEFAULT_SCOPES,
    authenticate_client,
    bound_mcp_resource,
    client_allows_grant,
    expiry,
    issuer,
    issues_refresh_token,
    normalize_grant_types,
    normalize_resource,
    normalize_scope,
    redirect_registrable_domain,
    redirect_uri_allowed,
    resource_url,
)
from conauth.oauth.pkce import pkce_format_valid
from conauth.ratelimit import client_ip
from conauth.totp import totp_is_enabled, verify_totp_or_recovery
from conauth.web.csrf import CSRF_FIELD, ensure_csrf_token, safe_login_next, validate_browser_post
from conauth.web.headers import consent_csp
from conauth.web.session import (
    clear_pending_login,
    create_pending_login,
    is_admin_authenticated,
    pending_login_next,
)

router = APIRouter()

MAX_REDIRECT_URIS = 20
MAX_REDIRECT_URI_LENGTH = 2048


def _settings(request: Request):
    return request.app.state.settings


def _oauth_error(error: str, description: str, status: int = 400) -> JSONResponse:
    return JSONResponse({"error": error, "error_description": description}, status_code=status)


def _as_metadata(settings) -> dict[str, Any]:
    base = issuer(settings)
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/authorize",
        "token_endpoint": f"{base}/token",
        "registration_endpoint": f"{base}/register",
        "revocation_endpoint": f"{base}/revoke",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "scopes_supported": DEFAULT_SCOPES,
        "client_id_metadata_document_supported": True,
        "resource_indicators_supported": True,
        "revocation_endpoint_auth_methods_supported": [
            "none",
            "client_secret_post",
            "client_secret_basic",
        ],
    }


def _prm(settings, server_id: str | None = None) -> dict[str, Any]:
    return {
        "resource": resource_url(settings, server_id),
        "authorization_servers": [issuer(settings)],
        "scopes_supported": ["mcp:tools"],
        "bearer_methods_supported": ["header"],
        "resource_name": f"ConAuth MCP {server_id}" if server_id else "ConAuth",
    }


def _aware(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=utcnow().tzinfo)
    return value


def _server_ids(request: Request) -> set[str]:
    return set(request.app.state.manager.config.mcp_servers)


def _csrf_from_form(form: dict[str, Any]) -> str:
    return str(form.get(CSRF_FIELD) or "")


def _login_page(request: Request, next_value: str, error: str | None, status: int = 200) -> HTMLResponse:
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "login.html",
        {
            "title": "Sign in to ConAuth",
            "next": safe_login_next(next_value),
            "error": error,
            "csrf_token": ensure_csrf_token(request),
        },
        status_code=status,
    )


def revoke_refresh_family(session, family_id: str | None, now) -> None:
    if not family_id:
        return
    for item in session.scalars(select(RefreshToken).where(RefreshToken.family_id == family_id)):
        item.revoked_at = now
    for item in session.scalars(select(AccessToken).where(AccessToken.refresh_family == family_id)):
        item.revoked_at = now


def revoke_code_issuance(session, row: AuthorizationCode, now) -> None:
    if row.issued_access_hash:
        access = session.get(AccessToken, row.issued_access_hash)
        if access is not None:
            access.revoked_at = now
            if access.refresh_family:
                revoke_refresh_family(session, access.refresh_family, now)
    if row.issued_family_id:
        revoke_refresh_family(session, row.issued_family_id, now)


def expire_unused_clients(settings) -> None:
    now = utcnow()
    unapproved = now - timedelta(seconds=settings.unused_client_ttl)
    # An approved client can refresh its access until the refresh token expires.
    idle = now - timedelta(seconds=max(settings.unused_client_ttl, settings.refresh_token_ttl))
    with session_scope() as session:
        session.execute(
            delete(OAuthClient).where(OAuthClient.last_used_at.is_(None), OAuthClient.created_at <= unapproved)
        )
        session.execute(
            update(OAuthClient)
            .where(OAuthClient.revoked_at.is_(None), OAuthClient.last_used_at <= idle)
            .values(revoked_at=now)
        )
        session.execute(delete(CimdCache).where(CimdCache.expires_at <= now))


def _make_room_for_client(session, limit: int) -> None:
    """Drop the oldest registrations nobody approved, so a flood cannot block new ones."""
    waiting = (
        select(OAuthClient.client_id)
        .where(OAuthClient.last_used_at.is_(None), OAuthClient.registration_type == "dcr")
        .order_by(OAuthClient.created_at.desc())
        .offset(max(limit - 1, 0))
    )
    for client_id in session.scalars(waiting).all():
        session.execute(delete(OAuthClient).where(OAuthClient.client_id == client_id))


@router.get("/.well-known/oauth-authorization-server")
async def authorization_server_metadata(request: Request) -> dict[str, Any]:
    return _as_metadata(_settings(request))


@router.get("/.well-known/openid-configuration")
async def openid_configuration() -> JSONResponse:
    return JSONResponse({"error": "not_found", "error_description": "OIDC is not implemented"}, status_code=404)


@router.get("/.well-known/oauth-protected-resource")
async def protected_resource_metadata(request: Request) -> dict[str, Any]:
    return _prm(_settings(request))


@router.get("/.well-known/oauth-protected-resource/{path:path}")
async def protected_resource_metadata_path(request: Request, path: str) -> JSONResponse:
    settings = _settings(request)
    parts = [part for part in path.split("/") if part]
    if len(parts) == 2 and parts[0] == "mcp":
        server_id = parts[1]
        if server_id not in request.app.state.manager.upstreams:
            return JSONResponse({"error": "unknown_resource"}, status_code=404)
        return JSONResponse(_prm(settings, server_id))
    return JSONResponse(_prm(settings))


@router.post("/register")
async def register_client(request: Request) -> JSONResponse:
    settings = _settings(request)
    if not request.app.state.dcr_limiter.allow(client_ip(request)):
        return _oauth_error("temporarily_unavailable", "registration rate limit exceeded", 429)
    expire_unused_clients(settings)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return _oauth_error("invalid_client_metadata", "JSON body required")
    if not isinstance(body, dict):
        return _oauth_error("invalid_client_metadata", "JSON object required")
    redirect_uris = body.get("redirect_uris") or []
    if not isinstance(redirect_uris, list) or not redirect_uris:
        return _oauth_error("invalid_redirect_uri", "redirect_uris is required")
    if len(redirect_uris) > MAX_REDIRECT_URIS:
        return _oauth_error("invalid_redirect_uri", "too many redirect_uris")
    for uri in redirect_uris:
        if not isinstance(uri, str) or len(uri) > MAX_REDIRECT_URI_LENGTH or not redirect_uri_allowed(uri):
            return _oauth_error("invalid_redirect_uri", "redirect_uri not allowed")
    auth_method = body.get("token_endpoint_auth_method") or "none"
    if auth_method not in {"none", "client_secret_post", "client_secret_basic"}:
        return _oauth_error("invalid_client_metadata", "unsupported token_endpoint_auth_method")
    grant_types = normalize_grant_types(body.get("grant_types"))
    if grant_types is None:
        return _oauth_error("invalid_client_metadata", "unsupported grant_types")
    client_id = new_token(16)
    client_secret = None if auth_method == "none" else new_token(24)
    with session_scope() as session:
        _make_room_for_client(session, settings.dcr_max_clients)
        session.add(
            OAuthClient(
                client_id=client_id,
                client_secret_hash=hash_secret(client_secret) if client_secret else None,
                client_name=str(body.get("client_name") or "MCP client")[:256],
                redirect_uris=json.dumps(redirect_uris),
                grant_types=json.dumps([] if body.get("grant_types") is None else grant_types),
                token_endpoint_auth_method=auth_method,
                registration_type="dcr",
            )
        )
    payload: dict[str, Any] = {
        "client_id": client_id,
        "client_id_issued_at": int(utcnow().timestamp()),
        "client_name": body.get("client_name") or "MCP client",
        "redirect_uris": redirect_uris,
        "grant_types": grant_types,
        "response_types": ["code"],
        "token_endpoint_auth_method": auth_method,
    }
    if client_secret:
        payload["client_secret"] = client_secret
        payload["client_secret_expires_at"] = 0
    return JSONResponse(payload, status_code=201)


def _authorize_params(source: dict[str, Any]) -> dict[str, str]:
    keys = (
        "response_type",
        "client_id",
        "redirect_uri",
        "state",
        "code_challenge",
        "code_challenge_method",
        "scope",
        "resource",
    )
    return {key: str(source.get(key) or "") for key in keys}


def _check_authorize_params(request: Request, params: dict[str, str]) -> str | None:
    """Checks that need no lookup. Return an error message or None."""
    settings = _settings(request)
    if params["response_type"] != "code":
        return "response_type must be code"
    if not params["client_id"]:
        return "client_id is required"
    if not params["redirect_uri"] or not redirect_uri_allowed(params["redirect_uri"]):
        return "redirect_uri is invalid"
    if params["code_challenge_method"] != "S256" or not pkce_format_valid(params["code_challenge"]):
        return "PKCE S256 is required"
    if not params["resource"]:
        return "resource is required"
    bound = bound_mcp_resource(params["resource"], settings, _server_ids(request))
    if bound is None:
        return "resource must be a single MCP server URL"
    params["resource"] = bound
    params["scope"] = normalize_scope(params["scope"])
    if is_cimd_client_id(params["client_id"]):
        try:
            validate_client_id_url(params["client_id"], settings)
        except CimdError as exc:
            return str(exc)
    return None


async def _authorize_client(request: Request, params: dict[str, str]) -> tuple[OAuthClient | None, str | None]:
    """Resolve the client. Call it only for a signed-in admin: a CIMD client_id is fetched."""
    try:
        client = await resolve_client(params["client_id"], _settings(request))
    except CimdError as exc:
        return None, str(exc)
    if client is None:
        return None, "unknown client_id"
    if not redirect_registered(client, params["redirect_uri"]):
        return None, "redirect_uri is not registered for this client"
    return client, None


def _authorize_error(request: Request, message: str, status: int = 400) -> HTMLResponse:
    return request.app.state.templates.TemplateResponse(
        request,
        "error.html",
        {"title": "Authorization error", "message": message, "csrf_token": ensure_csrf_token(request)},
        status_code=status,
    )


def _authorize_next(request: Request) -> str:
    path = request.url.path
    if request.url.query:
        return f"{path}?{request.url.query}"
    return path


@router.get("/authorize", response_model=None)
async def authorize_get(request: Request) -> HTMLResponse | RedirectResponse:
    params = _authorize_params(dict(request.query_params))
    error = _check_authorize_params(request, params)
    if error:
        return _authorize_error(request, error)
    if not is_admin_authenticated(request):
        if totp_is_enabled() and pending_login_next(request) is not None:
            return RedirectResponse("/login/totp", status_code=303)
        return _login_page(request, _authorize_next(request), None)
    client, error = await _authorize_client(request, params)
    if client is None:
        return _authorize_error(request, error or "unknown client_id")
    settings = _settings(request)
    localhost_warning = params["redirect_uri"].startswith("http://localhost") or params[
        "redirect_uri"
    ].startswith("http://127.0.0.1")
    response = request.app.state.templates.TemplateResponse(
        request,
        "consent.html",
        {
            "title": "Authorize application",
            "client": {
                "client_id": client.client_id,
                "client_name": client.client_name,
                "registration_type": client.registration_type,
                "registrable_domain": redirect_registrable_domain(params["redirect_uri"]),
                "stays_connected": issues_refresh_token(client, params["scope"]),
            },
            "params": params,
            "localhost_warning": localhost_warning,
            "refresh_hours": max(1, min(settings.refresh_token_ttl, settings.refresh_token_max_age) // 3600),
            "max_days": max(1, settings.refresh_token_max_age // 86400),
            "csrf_token": ensure_csrf_token(request),
        },
    )
    response.headers["Content-Security-Policy"] = consent_csp(params["redirect_uri"])
    return response


@router.post("/authorize", response_model=None)
async def authorize_post(request: Request) -> RedirectResponse | HTMLResponse:
    form = dict(await request.form())
    if not validate_browser_post(request, _csrf_from_form(form)):
        return _authorize_error(request, "CSRF check failed", 403)
    params = _authorize_params(form)
    error = _check_authorize_params(request, params)
    if error:
        return _authorize_error(request, error)
    if not is_admin_authenticated(request):
        return RedirectResponse(url=f"/authorize?{urlencode(params)}", status_code=303)
    client, error = await _authorize_client(request, params)
    if client is None:
        return _authorize_error(request, error or "unknown client_id")
    decision = str(form.get("decision") or "")
    redirect_uri = params["redirect_uri"]
    state = params["state"]
    if decision != "approve":
        query = {"error": "access_denied"}
        if state:
            query["state"] = state
        response = RedirectResponse(f"{redirect_uri}?{urlencode(query)}", status_code=303)
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    code = new_token(24)
    settings = _settings(request)
    with session_scope() as session:
        session.add(
            AuthorizationCode(
                code_hash=hash_token(code),
                client_id=params["client_id"],
                redirect_uri=redirect_uri,
                code_challenge=params["code_challenge"],
                scope=params["scope"],
                resource=params["resource"],
                expires_at=expiry(settings.auth_code_ttl),
            )
        )
        approve_client(session, client)
    query = {"code": code}
    if state:
        query["state"] = state
    sep = "&" if "?" in redirect_uri else "?"
    response = RedirectResponse(f"{redirect_uri}{sep}{urlencode(query)}", status_code=303)
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _client_credentials(request: Request, form: dict[str, Any]) -> tuple[str, str | None]:
    client_id = str(form.get("client_id") or "")
    client_secret = form.get("client_secret")
    header = request.headers.get("authorization") or ""
    if header.lower().startswith("basic "):
        import base64

        try:
            decoded = base64.b64decode(header.split(" ", 1)[1]).decode("utf-8")
            basic_id, _, basic_secret = decoded.partition(":")
            client_id = client_id or basic_id
            client_secret = client_secret or basic_secret
        except Exception:  # noqa: BLE001
            pass
    secret = str(client_secret) if client_secret else None
    return client_id, secret


def _issue_tokens(
    session,
    settings,
    client_id: str,
    scope: str,
    resource: str,
    *,
    with_refresh: bool,
    family_id: str | None = None,
    family_end=None,
) -> dict[str, Any]:
    access = new_token(32)
    family = family_id
    refresh = None
    access_hash = hash_token(access)
    if with_refresh:
        refresh = new_token(32)
        family = family_id or new_token(12)
        family_end = family_end or expiry(settings.refresh_token_max_age)
        session.add(
            RefreshToken(
                token_hash=hash_token(refresh),
                family_id=family,
                client_id=client_id,
                scope=scope,
                resource=resource,
                expires_at=min(expiry(settings.refresh_token_ttl), family_end),
            )
        )
    session.add(
        AccessToken(
            token_hash=access_hash,
            client_id=client_id,
            scope=scope,
            resource=resource,
            expires_at=expiry(settings.access_token_ttl),
            refresh_family=family,
        )
    )
    payload: dict[str, Any] = {
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": settings.access_token_ttl,
        "scope": scope,
        "resource": resource,
        "_access_hash": access_hash,
        "_family_id": family,
    }
    if refresh:
        payload["refresh_token"] = refresh
    return payload


def _public_token_payload(tokens: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in tokens.items() if not key.startswith("_")}


@router.post("/token")
async def token(request: Request) -> JSONResponse:
    settings = _settings(request)
    form = dict(await request.form())
    grant_type = str(form.get("grant_type") or "")
    client_id, client_secret = _client_credentials(request, form)
    requested_resource = str(form.get("resource") or "")
    if grant_type not in {"authorization_code", "refresh_token"}:
        return _oauth_error("unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
    if not client_id:
        return _oauth_error("invalid_client", "client_id is required", 401)
    if grant_type == "authorization_code":
        if not str(form.get("code") or "") or not str(form.get("code_verifier") or ""):
            return _oauth_error("invalid_request", "code and code_verifier are required")
        if not pkce_format_valid(str(form.get("code_verifier") or "")):
            return _oauth_error("invalid_grant", "PKCE verification failed")
    if grant_type == "refresh_token" and not str(form.get("refresh_token") or ""):
        return _oauth_error("invalid_request", "refresh_token is required")

    # A CIMD client uses the metadata stored when the admin approved it. Nothing is fetched here.
    with session_scope() as session:
        resolved = authenticate_client(session, client_id, client_secret)
        if resolved is None:
            return _oauth_error("invalid_client", "unknown client or failed client authentication", 401)
        if not client_allows_grant(resolved, grant_type):
            return _oauth_error("unauthorized_client", "grant type is not allowed for this client")

        if grant_type == "authorization_code":
            code = str(form.get("code") or "")
            verifier = str(form.get("code_verifier") or "")
            redirect_uri = str(form.get("redirect_uri") or "")
            if not code or not verifier:
                return _oauth_error("invalid_request", "code and code_verifier are required")
            row = session.get(AuthorizationCode, hash_token(code))
            now = utcnow()
            if row is None:
                return _oauth_error("invalid_grant", "authorization code is invalid")
            if row.used_at is not None:
                revoke_code_issuance(session, row, now)
                return _oauth_error("invalid_grant", "authorization code is invalid")
            if _aware(row.expires_at) <= now:
                return _oauth_error("invalid_grant", "authorization code expired")
            if row.client_id != client_id or row.redirect_uri != redirect_uri:
                return _oauth_error("invalid_grant", "authorization code mismatch")
            if pkce_s256(verifier) != row.code_challenge:
                return _oauth_error("invalid_grant", "PKCE verification failed")
            resource = normalize_resource(row.resource)
            if requested_resource and normalize_resource(requested_resource) != resource:
                return _oauth_error("invalid_target", "resource does not match authorization")
            consumed = session.execute(
                update(AuthorizationCode)
                .where(
                    AuthorizationCode.code_hash == row.code_hash,
                    AuthorizationCode.used_at.is_(None),
                )
                .values(used_at=now)
            )
            if consumed.rowcount != 1:
                session.refresh(row)
                revoke_code_issuance(session, row, now)
                return _oauth_error("invalid_grant", "authorization code is invalid")
            tokens = _issue_tokens(
                session,
                settings,
                client_id,
                row.scope,
                row.resource,
                with_refresh=issues_refresh_token(resolved, row.scope),
            )
            row.issued_access_hash = tokens["_access_hash"]
            row.issued_family_id = tokens["_family_id"]
            resolved.last_used_at = now
            return JSONResponse(_public_token_payload(tokens))

        if grant_type == "refresh_token":
            refresh = str(form.get("refresh_token") or "")
            if not refresh:
                return _oauth_error("invalid_request", "refresh_token is required")
            row = session.get(RefreshToken, hash_token(refresh))
            now = utcnow()
            if row is None:
                return _oauth_error("invalid_grant", "refresh token is invalid")
            if row.client_id != client_id:
                return _oauth_error("invalid_grant", "refresh token client mismatch")
            if row.revoked_at is not None or row.replaced_by is not None:
                revoke_refresh_family(session, row.family_id, now)
                return _oauth_error("invalid_grant", "refresh token reuse detected")
            if _aware(row.expires_at) <= now:
                return _oauth_error("invalid_grant", "refresh token expired")
            if requested_resource and normalize_resource(requested_resource) != normalize_resource(row.resource):
                return _oauth_error("invalid_target", "resource does not match refresh token")
            approved_at = session.scalar(
                select(func.min(RefreshToken.created_at)).where(RefreshToken.family_id == row.family_id)
            )
            family_end = _aware(approved_at) + timedelta(seconds=settings.refresh_token_max_age)
            if family_end <= now:
                return _oauth_error("invalid_grant", "refresh token expired")
            rotated = session.execute(
                update(RefreshToken)
                .where(
                    RefreshToken.token_hash == row.token_hash,
                    RefreshToken.replaced_by.is_(None),
                    RefreshToken.revoked_at.is_(None),
                )
                .values(revoked_at=now)
            )
            if rotated.rowcount != 1:
                revoke_refresh_family(session, row.family_id, now)
                return _oauth_error("invalid_grant", "refresh token reuse detected")
            tokens = _issue_tokens(
                session,
                settings,
                client_id,
                row.scope,
                row.resource,
                with_refresh=True,
                family_id=row.family_id,
                family_end=family_end,
            )
            if "refresh_token" in tokens:
                row.replaced_by = hash_token(tokens["refresh_token"])
            old_access = session.scalars(
                select(AccessToken).where(
                    AccessToken.refresh_family == row.family_id,
                    AccessToken.revoked_at.is_(None),
                )
            ).all()
            new_hash = tokens["_access_hash"]
            for item in old_access:
                if item.token_hash != new_hash:
                    item.revoked_at = now
            resolved.last_used_at = now
            return JSONResponse(_public_token_payload(tokens))

    return _oauth_error("unsupported_grant_type", "grant_type must be authorization_code or refresh_token")


@router.post("/revoke")
async def revoke(request: Request) -> JSONResponse:
    form = dict(await request.form())
    token_value = str(form.get("token") or "")
    if not token_value:
        return JSONResponse({}, status_code=200)
    hashed = hash_token(token_value)
    now = utcnow()
    with session_scope() as session:
        access = session.get(AccessToken, hashed)
        if access:
            access.revoked_at = now
            revoke_refresh_family(session, access.refresh_family, now)
        refresh = session.get(RefreshToken, hashed)
        if refresh:
            refresh.revoked_at = now
            revoke_refresh_family(session, refresh.family_id, now)
    return JSONResponse({}, status_code=200)


@router.post("/login", response_model=None)
async def login(
    request: Request,
    password: str = Form(...),
    next: str = Form("/admin"),
    csrf_token: str = Form(""),
) -> RedirectResponse | HTMLResponse:
    import asyncio

    from conauth.crypto import constant_time_equals
    from conauth.web.session import create_admin_session

    settings = _settings(request)
    templates = request.app.state.templates
    guard = request.app.state.login_guard
    ip = client_ip(request)
    next_value = safe_login_next(next)
    if not validate_browser_post(request, csrf_token):
        return _login_page(request, next_value, "CSRF check failed", 403)
    retry_after = guard.retry_after(ip)
    if retry_after is not None:
        response = templates.TemplateResponse(
            request,
            "login.html",
            {
                "title": "Sign in to ConAuth",
                "next": next_value,
                "error": "Too many login attempts",
                "csrf_token": ensure_csrf_token(request),
            },
            status_code=429,
        )
        response.headers["Retry-After"] = str(retry_after)
        return response
    guard.record_attempt(ip)
    delay = guard.failure_delay(ip)
    if delay:
        await asyncio.sleep(delay)
    if not constant_time_equals(password, settings.admin_password):
        guard.record_failure(ip)
        locked = guard.lockout_retry_after(ip)
        status = 429 if locked is not None else 401
        error = "Too many login attempts" if locked is not None else "Invalid password"
        response = templates.TemplateResponse(
            request,
            "login.html",
            {
                "title": "Sign in to ConAuth",
                "next": next_value,
                "error": error,
                "csrf_token": ensure_csrf_token(request),
            },
            status_code=status,
        )
        if locked is not None:
            response.headers["Retry-After"] = str(locked)
        return response
    guard.record_success(ip)
    if totp_is_enabled():
        response = RedirectResponse("/login/totp", status_code=303)
        create_pending_login(response, settings, next_value)
        response.headers["Referrer-Policy"] = "no-referrer"
        return response
    response = RedirectResponse(next_value, status_code=303)
    create_admin_session(response, settings, request)
    clear_pending_login(response)
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _totp_page(request: Request, error: str | None, status: int = 200) -> HTMLResponse:
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request,
        "totp.html",
        {
            "title": "Two-factor authentication",
            "error": error,
            "csrf_token": ensure_csrf_token(request),
        },
        status_code=status,
    )


@router.get("/login/totp", response_model=None)
async def login_totp_get(request: Request) -> RedirectResponse | HTMLResponse:
    if is_admin_authenticated(request):
        return RedirectResponse("/admin", status_code=303)
    if not totp_is_enabled() or pending_login_next(request) is None:
        return RedirectResponse("/admin", status_code=303)
    return _totp_page(request, None)


@router.post("/login/totp", response_model=None)
async def login_totp_post(
    request: Request,
    code: str = Form(...),
    csrf_token: str = Form(""),
) -> RedirectResponse | HTMLResponse:
    import asyncio

    from conauth.web.session import create_admin_session

    settings = _settings(request)
    templates = request.app.state.templates
    guard = request.app.state.totp_guard
    ip = client_ip(request)
    next_value = pending_login_next(request)
    if not validate_browser_post(request, csrf_token):
        return _totp_page(request, "CSRF check failed", 403)
    if not totp_is_enabled() or next_value is None:
        return RedirectResponse("/admin", status_code=303)
    next_value = safe_login_next(next_value)
    retry_after = guard.retry_after(ip)
    if retry_after is not None:
        response = _totp_page(request, "Too many login attempts", 429)
        response.headers["Retry-After"] = str(retry_after)
        return response
    guard.record_attempt(ip)
    delay = guard.failure_delay(ip)
    if delay:
        await asyncio.sleep(delay)
    if not verify_totp_or_recovery(settings.secret_key, code):
        guard.record_failure(ip)
        locked = guard.lockout_retry_after(ip)
        status = 429 if locked is not None else 401
        error = "Too many login attempts" if locked is not None else "Invalid authentication code"
        response = templates.TemplateResponse(
            request,
            "totp.html",
            {
                "title": "Two-factor authentication",
                "error": error,
                "csrf_token": ensure_csrf_token(request),
            },
            status_code=status,
        )
        if locked is not None:
            response.headers["Retry-After"] = str(locked)
        return response
    guard.record_success(ip)
    response = RedirectResponse(next_value, status_code=303)
    create_admin_session(response, settings, request)
    clear_pending_login(response)
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@router.post("/logout")
async def logout(request: Request) -> RedirectResponse:
    from conauth.web.session import clear_admin_cookie, revoke_admin_session

    form = dict(await request.form())
    if not validate_browser_post(request, _csrf_from_form(form)):
        return RedirectResponse("/admin", status_code=303)
    revoke_admin_session(request)
    response = RedirectResponse("/admin", status_code=303)
    clear_admin_cookie(response)
    clear_pending_login(response)
    response.headers["Referrer-Policy"] = "no-referrer"
    return response
