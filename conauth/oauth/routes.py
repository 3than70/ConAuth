"""OAuth 2.1 endpoints: discovery, DCR, authorize, token, revoke."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy import select

from conauth.crypto import hash_secret, hash_token, new_token, pkce_s256
from conauth.db import (
    AccessToken,
    AuthorizationCode,
    OAuthClient,
    RefreshToken,
    session_scope,
    utcnow,
)
from conauth.oauth.cimd import CimdError, is_cimd_client_id, redirect_registered, resolve_client, validate_client_id_url
from conauth.oauth.helpers import (
    DEFAULT_SCOPES,
    authenticate_client,
    expiry,
    issuer,
    normalize_resource,
    normalize_scope,
    parse_redirect_uris,
    redirect_uri_allowed,
    resource_url,
)
from conauth.web.session import is_admin_authenticated

router = APIRouter()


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


@router.get("/.well-known/oauth-authorization-server")
@router.get("/.well-known/openid-configuration")
async def authorization_server_metadata(request: Request) -> dict[str, Any]:
    return _as_metadata(_settings(request))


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
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return _oauth_error("invalid_client_metadata", "JSON body required")
    if not isinstance(body, dict):
        return _oauth_error("invalid_client_metadata", "JSON object required")
    redirect_uris = body.get("redirect_uris") or []
    if not isinstance(redirect_uris, list) or not redirect_uris:
        return _oauth_error("invalid_redirect_uri", "redirect_uris is required")
    for uri in redirect_uris:
        if not isinstance(uri, str) or not redirect_uri_allowed(uri):
            return _oauth_error("invalid_redirect_uri", f"redirect_uri not allowed: {uri}")
    auth_method = body.get("token_endpoint_auth_method") or "none"
    if auth_method not in {"none", "client_secret_post", "client_secret_basic"}:
        return _oauth_error("invalid_client_metadata", "unsupported token_endpoint_auth_method")
    grant_types = body.get("grant_types") or ["authorization_code", "refresh_token"]
    client_id = new_token(16)
    client_secret = None if auth_method == "none" else new_token(24)
    with session_scope() as session:
        session.add(
            OAuthClient(
                client_id=client_id,
                client_secret_hash=hash_secret(client_secret) if client_secret else None,
                client_name=str(body.get("client_name") or "MCP client"),
                redirect_uris=json.dumps(redirect_uris),
                grant_types=json.dumps(grant_types),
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


async def _validate_authorize(request: Request, params: dict[str, str]) -> tuple[Any, str | None]:
    settings = _settings(request)
    if params["response_type"] != "code":
        return None, "response_type must be code"
    if not params["client_id"]:
        return None, "client_id is required"
    if not params["redirect_uri"] or not redirect_uri_allowed(params["redirect_uri"]):
        return None, "redirect_uri is invalid"
    if params["code_challenge_method"] != "S256" or not params["code_challenge"]:
        return None, "PKCE S256 is required"
    resource = params["resource"] or resource_url(settings)
    params["resource"] = normalize_resource(resource)
    params["scope"] = normalize_scope(params["scope"])
    if is_cimd_client_id(params["client_id"]):
        try:
            validate_client_id_url(params["client_id"], settings)
        except CimdError as exc:
            return None, str(exc)
    with session_scope() as session:
        try:
            client = await resolve_client(session, params["client_id"], settings)
        except CimdError as exc:
            return None, str(exc)
        if client is None:
            return None, "unknown client_id"
        if not redirect_registered(client, params["redirect_uri"]):
            return None, "redirect_uri is not registered for this client"
        snapshot = {
            "client_id": client.client_id,
            "client_name": client.client_name,
            "redirect_uris": parse_redirect_uris(client.redirect_uris),
        }
    return snapshot, None


@router.get("/authorize", response_class=HTMLResponse)
async def authorize_get(request: Request) -> HTMLResponse:
    params = _authorize_params(dict(request.query_params))
    client, error = await _validate_authorize(request, params)
    templates = request.app.state.templates
    if error:
        return templates.TemplateResponse(
            request,
            "error.html",
            {"title": "Authorization error", "message": error},
            status_code=400,
        )
    if not is_admin_authenticated(request):
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "title": "Sign in to ConAuth",
                "next": str(request.url),
                "error": None,
            },
        )
    localhost_warning = params["redirect_uri"].startswith("http://localhost") or params[
        "redirect_uri"
    ].startswith("http://127.0.0.1")
    return templates.TemplateResponse(
        request,
        "consent.html",
        {
            "title": "Authorize application",
            "client": client,
            "params": params,
            "localhost_warning": localhost_warning,
        },
    )


@router.post("/authorize", response_model=None)
async def authorize_post(request: Request) -> RedirectResponse | HTMLResponse:
    form = dict(await request.form())
    params = _authorize_params(form)
    client, error = await _validate_authorize(request, params)
    templates = request.app.state.templates
    if error:
        return templates.TemplateResponse(
            request,
            "error.html",
            {"title": "Authorization error", "message": error},
            status_code=400,
        )
    if not is_admin_authenticated(request):
        return RedirectResponse(url=f"/authorize?{urlencode(params)}", status_code=303)
    decision = str(form.get("decision") or "")
    redirect_uri = params["redirect_uri"]
    state = params["state"]
    if decision != "approve":
        query = {"error": "access_denied"}
        if state:
            query["state"] = state
        return RedirectResponse(f"{redirect_uri}?{urlencode(query)}", status_code=303)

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
    query = {"code": code}
    if state:
        query["state"] = state
    sep = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(f"{redirect_uri}{sep}{urlencode(query)}", status_code=303)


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
    family_id: str | None = None,
) -> dict[str, Any]:
    access = new_token(32)
    family = family_id
    refresh = None
    if "offline_access" in scope.split():
        refresh = new_token(32)
        family = family_id or new_token(12)
        session.add(
            RefreshToken(
                token_hash=hash_token(refresh),
                family_id=family,
                client_id=client_id,
                scope=scope,
                resource=resource,
                expires_at=expiry(settings.refresh_token_ttl),
            )
        )
    session.add(
        AccessToken(
            token_hash=hash_token(access),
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
    }
    if refresh:
        payload["refresh_token"] = refresh
    return payload


@router.post("/token")
async def token(request: Request) -> JSONResponse:
    settings = _settings(request)
    form = dict(await request.form())
    grant_type = str(form.get("grant_type") or "")
    client_id, client_secret = _client_credentials(request, form)
    resource = normalize_resource(str(form.get("resource") or resource_url(settings)))
    if grant_type not in {"authorization_code", "refresh_token"}:
        return _oauth_error("unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
    if not client_id:
        return _oauth_error("invalid_client", "client_id is required", 401)
    if grant_type == "authorization_code":
        if not str(form.get("code") or "") or not str(form.get("code_verifier") or ""):
            return _oauth_error("invalid_request", "code and code_verifier are required")
    if grant_type == "refresh_token" and not str(form.get("refresh_token") or ""):
        return _oauth_error("invalid_request", "refresh_token is required")
    if is_cimd_client_id(client_id):
        try:
            validate_client_id_url(client_id, settings)
        except CimdError as exc:
            return _oauth_error("invalid_client", str(exc), 401)

    with session_scope() as session:
        try:
            resolved = await resolve_client(session, client_id, settings)
        except CimdError as exc:
            return _oauth_error("invalid_client", str(exc), 401)
        if resolved is None:
            return _oauth_error("invalid_client", "unknown client", 401)
        authed = authenticate_client(session, client_id, client_secret)
        if authed is None and resolved.token_endpoint_auth_method != "none":
            return _oauth_error("invalid_client", "client authentication failed", 401)
        if resolved.token_endpoint_auth_method == "none":
            authed = resolved
        if authed is None:
            return _oauth_error("invalid_client", "client authentication failed", 401)

        if grant_type == "authorization_code":
            code = str(form.get("code") or "")
            verifier = str(form.get("code_verifier") or "")
            redirect_uri = str(form.get("redirect_uri") or "")
            if not code or not verifier:
                return _oauth_error("invalid_request", "code and code_verifier are required")
            row = session.get(AuthorizationCode, hash_token(code))
            if row is None or row.used_at is not None:
                return _oauth_error("invalid_grant", "authorization code is invalid")
            expires = row.expires_at
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=utcnow().tzinfo)
            if expires <= utcnow():
                return _oauth_error("invalid_grant", "authorization code expired")
            if row.client_id != client_id or row.redirect_uri != redirect_uri:
                return _oauth_error("invalid_grant", "authorization code mismatch")
            if pkce_s256(verifier) != row.code_challenge:
                return _oauth_error("invalid_grant", "PKCE verification failed")
            if normalize_resource(row.resource) != resource and resource != normalize_resource(
                resource_url(settings)
            ):
                if resource != normalize_resource(row.resource):
                    return _oauth_error("invalid_target", "resource does not match authorization")
            requested = str(form.get("resource") or "")
            if requested and normalize_resource(requested) not in {
                normalize_resource(row.resource),
                normalize_resource(resource_url(settings)),
            }:
                return _oauth_error("invalid_target", "resource does not match authorization")
            row.used_at = utcnow()
            tokens = _issue_tokens(session, settings, client_id, row.scope, row.resource)
            return JSONResponse(tokens)

        if grant_type == "refresh_token":
            refresh = str(form.get("refresh_token") or "")
            if not refresh:
                return _oauth_error("invalid_request", "refresh_token is required")
            row = session.get(RefreshToken, hash_token(refresh))
            if row is None:
                return _oauth_error("invalid_grant", "refresh token is invalid")
            if row.client_id != client_id:
                return _oauth_error("invalid_grant", "refresh token client mismatch")
            if row.revoked_at is not None or row.replaced_by is not None:
                family = session.scalars(
                    select(RefreshToken).where(RefreshToken.family_id == row.family_id)
                ).all()
                now = utcnow()
                for item in family:
                    item.revoked_at = now
                access_rows = session.scalars(
                    select(AccessToken).where(AccessToken.refresh_family == row.family_id)
                ).all()
                for item in access_rows:
                    item.revoked_at = now
                return _oauth_error("invalid_grant", "refresh token reuse detected")
            expires = row.expires_at
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=utcnow().tzinfo)
            if expires <= utcnow():
                return _oauth_error("invalid_grant", "refresh token expired")
            requested_resource = normalize_resource(str(form.get("resource") or row.resource))
            if requested_resource not in {
                normalize_resource(row.resource),
                normalize_resource(resource_url(settings)),
            }:
                return _oauth_error("invalid_target", "resource does not match refresh token")
            row.revoked_at = utcnow()
            tokens = _issue_tokens(
                session, settings, client_id, row.scope, row.resource, family_id=row.family_id
            )
            if "refresh_token" in tokens:
                row.replaced_by = hash_token(tokens["refresh_token"])
            old_access = session.scalars(
                select(AccessToken).where(
                    AccessToken.refresh_family == row.family_id,
                    AccessToken.revoked_at.is_(None),
                )
            ).all()
            new_hash = hash_token(tokens["access_token"])
            now = utcnow()
            for item in old_access:
                if item.token_hash != new_hash:
                    item.revoked_at = now
            return JSONResponse(tokens)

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
        refresh = session.get(RefreshToken, hashed)
        if refresh:
            refresh.revoked_at = now
            family = session.scalars(
                select(RefreshToken).where(RefreshToken.family_id == refresh.family_id)
            ).all()
            for item in family:
                item.revoked_at = now
            access_rows = session.scalars(
                select(AccessToken).where(AccessToken.refresh_family == refresh.family_id)
            ).all()
            for item in access_rows:
                item.revoked_at = now
    return JSONResponse({}, status_code=200)


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


@router.post("/login", response_model=None)
async def login(
    request: Request,
    password: str = Form(...),
    next: str = Form("/admin"),
) -> RedirectResponse | HTMLResponse:
    import asyncio

    from conauth.crypto import constant_time_equals
    from conauth.web.session import set_admin_cookie

    settings = _settings(request)
    templates = request.app.state.templates
    guard = request.app.state.login_guard
    ip = _client_ip(request)
    retry_after = guard.retry_after(ip)
    if retry_after is not None:
        response = templates.TemplateResponse(
            request,
            "login.html",
            {"title": "Sign in to ConAuth", "next": next, "error": "Too many login attempts"},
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
            {"title": "Sign in to ConAuth", "next": next, "error": error},
            status_code=status,
        )
        if locked is not None:
            response.headers["Retry-After"] = str(locked)
        return response
    guard.record_success(ip)
    target = next if next.startswith("/") else "/admin"
    response = RedirectResponse(target, status_code=303)
    set_admin_cookie(response, settings)
    return response


@router.post("/logout")
async def logout() -> RedirectResponse:
    from conauth.web.session import clear_admin_cookie

    response = RedirectResponse("/admin", status_code=303)
    clear_admin_cookie(response)
    return response
