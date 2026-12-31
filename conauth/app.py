"""FastAPI application factory."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.requests import Request

from conauth.config import load_config
from conauth.db import init_db
from conauth.mcp.manager import McpManager
from conauth.mcp.routes import router as mcp_router
from conauth.oauth.cimd import reset_cimd_limiter
from conauth.oauth.routes import expire_unused_clients
from conauth.oauth.routes import router as oauth_router
from conauth.ratelimit import DualWindowLimiter, LoginGuard
from conauth.settings import Settings, get_settings
from conauth.web.admin import router as admin_router
from conauth.web.bodylimit import BodyLimitMiddleware
from conauth.web.csrf import attach_csrf_cookie, ensure_csrf_token
from conauth.web.headers import apply_security_headers
from conauth.web.i18n import language_context
from conauth.web.i18n import router as language_router
from conauth.web.session import is_admin_authenticated

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("conauth")

WEB_DIR = Path(__file__).resolve().parent / "web"


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    reset_cimd_limiter()
    init_db(settings)
    config = load_config(settings.resolved_config_path())
    manager = McpManager(config)
    templates = Jinja2Templates(
        directory=str(WEB_DIR / "templates"),
        context_processors=[language_context],
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        expire_unused_clients(settings)
        await manager.start()
        yield
        await manager.stop()

    app = FastAPI(title="ConAuth", version="1.0.0", lifespan=lifespan)
    app.state.settings = settings
    app.state.manager = manager
    app.state.templates = templates
    app.state.config = config
    app.state.login_guard = LoginGuard(
        ip_limit=settings.login_ip_limit,
        global_limit=settings.login_global_limit,
        window_seconds=settings.login_window_seconds,
        lockout_failures=settings.login_lockout_failures,
        lockout_seconds=settings.login_lockout_seconds,
        delay_base=settings.login_delay_base,
    )
    app.state.totp_guard = LoginGuard(
        ip_limit=settings.login_ip_limit,
        global_limit=settings.login_global_limit,
        window_seconds=settings.login_window_seconds,
        lockout_failures=settings.login_lockout_failures,
        lockout_seconds=settings.login_lockout_seconds,
        delay_base=settings.login_delay_base,
        # Reached only after the correct password. A 6-digit code needs a hard limit.
        global_blocks=True,
    )
    app.state.dcr_limiter = DualWindowLimiter(
        ip_limit=settings.dcr_ip_limit,
        global_limit=settings.dcr_global_limit,
        window_seconds=settings.dcr_window_seconds,
    )

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        ensure_csrf_token(request)
        response = await call_next(request)
        attach_csrf_cookie(request, response, settings)
        apply_security_headers(request, response)
        return response

    app.add_middleware(BodyLimitMiddleware, mcp_limit=settings.mcp_max_body_bytes)

    static_dir = WEB_DIR / "static"
    static_dir.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request) -> HTMLResponse:
        authenticated = is_admin_authenticated(request)
        servers = []
        if authenticated:
            servers = [
                {"id": server_id, "endpoint": f"{settings.public_url}/mcp/{server_id}"}
                for server_id in manager.config.mcp_servers
            ]
        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "title": "ConAuth",
                "servers": servers,
                "public_url": settings.public_url,
                "authenticated": authenticated,
                "csrf_token": ensure_csrf_token(request),
            },
        )

    app.include_router(oauth_router)
    app.include_router(admin_router)
    app.include_router(language_router)
    app.include_router(mcp_router)
    return app
