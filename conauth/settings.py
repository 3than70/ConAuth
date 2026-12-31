"""Environment-backed runtime settings."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_ADMIN_PASSWORD_LENGTH = 12
MIN_SECRET_KEY_LENGTH = 32
MIN_STATIC_TOKEN_LENGTH = 32
MIN_POSTGRES_PASSWORD_LENGTH = 16

# Published defaults and example placeholders. None of these may start the process.
FORBIDDEN_SECRETS = frozenset(
    {
        "change-me",
        "change-me-now",
        "dev-secret",
        "dev-secret-change-me",
        "replace-me",
        "replace-with-a-long-random-string",
        "changeme",
        "password",
        "admin",
        "secret",
        "conauth",
        "replace_db_password",
        "replace-db-password",
    }
)

CONAUTH_SECRET_ENV_NAMES = frozenset(
    {
        "CONAUTH_ADMIN_PASSWORD",
        "CONAUTH_SECRET_KEY",
        "CONAUTH_STATIC_TOKEN",
        "CONAUTH_DATABASE_URL",
        "POSTGRES_PASSWORD",
    }
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    public_url: str = Field(default="http://localhost:8080", alias="CONAUTH_PUBLIC_URL")
    admin_password: str = Field(alias="CONAUTH_ADMIN_PASSWORD")
    secret_key: str = Field(alias="CONAUTH_SECRET_KEY")
    database_url: str = Field(
        default="sqlite:///./data/conauth.db",
        alias="CONAUTH_DATABASE_URL",
    )
    config_path: str = Field(default="", alias="CONAUTH_CONFIG")
    static_token: str = Field(default="", alias="CONAUTH_STATIC_TOKEN")
    static_token_servers: str = Field(default="", alias="CONAUTH_STATIC_TOKEN_SERVERS")
    static_token_break_glass: bool = Field(default=False, alias="CONAUTH_STATIC_TOKEN_BREAK_GLASS")
    host: str = Field(default="0.0.0.0", alias="CONAUTH_HOST")
    port: int = Field(default=8080, alias="CONAUTH_PORT")
    trusted_proxies: str = Field(default="127.0.0.1,::1", alias="CONAUTH_TRUSTED_PROXIES")
    access_token_ttl: int = Field(default=3600, alias="CONAUTH_ACCESS_TOKEN_TTL")
    refresh_token_ttl: int = Field(default=60 * 60 * 24 * 30, alias="CONAUTH_REFRESH_TOKEN_TTL")
    refresh_token_max_age: int = Field(default=60 * 60 * 24 * 90, alias="CONAUTH_REFRESH_TOKEN_MAX_AGE")
    auth_code_ttl: int = Field(default=60, alias="CONAUTH_AUTH_CODE_TTL")
    allowed_origins: str = Field(default="", alias="CONAUTH_ALLOWED_ORIGINS")
    non_production: bool = Field(default=False, alias="CONAUTH_NON_PRODUCTION")
    cimd_allow_http: bool = Field(default=False, alias="CONAUTH_CIMD_ALLOW_HTTP")
    cimd_allow_private: bool = Field(default=False, alias="CONAUTH_CIMD_ALLOW_PRIVATE")
    login_ip_limit: int = Field(default=10, alias="CONAUTH_LOGIN_IP_LIMIT")
    login_global_limit: int = Field(default=50, alias="CONAUTH_LOGIN_GLOBAL_LIMIT")
    login_window_seconds: int = Field(default=900, alias="CONAUTH_LOGIN_WINDOW_SECONDS")
    login_lockout_failures: int = Field(default=5, alias="CONAUTH_LOGIN_LOCKOUT_FAILURES")
    login_lockout_seconds: int = Field(default=900, alias="CONAUTH_LOGIN_LOCKOUT_SECONDS")
    login_delay_base: float = Field(default=0.25, alias="CONAUTH_LOGIN_DELAY_BASE")
    cimd_fetch_limit: int = Field(default=30, alias="CONAUTH_CIMD_FETCH_LIMIT")
    cimd_fetch_window_seconds: int = Field(default=60, alias="CONAUTH_CIMD_FETCH_WINDOW_SECONDS")
    dcr_ip_limit: int = Field(default=10, alias="CONAUTH_DCR_IP_LIMIT")
    dcr_global_limit: int = Field(default=300, alias="CONAUTH_DCR_GLOBAL_LIMIT")
    dcr_window_seconds: int = Field(default=3600, alias="CONAUTH_DCR_WINDOW_SECONDS")
    dcr_max_clients: int = Field(default=200, alias="CONAUTH_DCR_MAX_CLIENTS")
    unused_client_ttl: int = Field(default=60 * 60 * 24 * 7, alias="CONAUTH_UNUSED_CLIENT_TTL")
    mcp_max_body_bytes: int = Field(default=4 * 1024 * 1024, alias="CONAUTH_MCP_MAX_BODY_BYTES")
    mcp_session_idle_seconds: int = Field(default=1800, alias="CONAUTH_MCP_SESSION_IDLE_SECONDS")
    allow_secret_expansion: bool = Field(default=False, alias="CONAUTH_ALLOW_SECRET_EXPANSION")
    postgres_password: str = Field(default="", alias="POSTGRES_PASSWORD")

    @field_validator("public_url")
    @classmethod
    def strip_slash(cls, value: str) -> str:
        return value.rstrip("/")

    @field_validator("admin_password", "secret_key", "static_token", "postgres_password", mode="before")
    @classmethod
    def empty_as_blank(cls, value: object) -> object:
        if value is None:
            return ""
        return value

    @model_validator(mode="after")
    def enforce_runtime_secrets(self) -> Settings:
        _require_secret("CONAUTH_ADMIN_PASSWORD", self.admin_password, MIN_ADMIN_PASSWORD_LENGTH)
        _require_secret("CONAUTH_SECRET_KEY", self.secret_key, MIN_SECRET_KEY_LENGTH)
        token = self.static_token.strip()
        self.static_token = token
        if token:
            _require_secret("CONAUTH_STATIC_TOKEN", token, MIN_STATIC_TOKEN_LENGTH)
            if self.cookie_secure and not self.static_token_break_glass:
                raise ValueError(
                    "CONAUTH_STATIC_TOKEN is refused when CONAUTH_PUBLIC_URL is HTTPS "
                    "unless CONAUTH_STATIC_TOKEN_BREAK_GLASS is set"
                )
            if not self.static_token_server_ids():
                raise ValueError(
                    "CONAUTH_STATIC_TOKEN requires CONAUTH_STATIC_TOKEN_SERVERS "
                    "with one or more MCP server ids"
                )
        if not self.non_production and not self.public_url.startswith("https://"):
            raise ValueError(
                "CONAUTH_PUBLIC_URL must be https:// unless CONAUTH_NON_PRODUCTION=true"
            )
        _reject_published_database_password(self.database_url, self.non_production)
        return self

    def resolved_config_path(self) -> Path:
        if self.config_path:
            return Path(self.config_path)
        for candidate in (Path("conauth.yaml"), Path("conauth.example.yaml")):
            if candidate.exists():
                return candidate
        return Path("conauth.yaml")

    def origin_allowlist(self) -> set[str]:
        extras = {item.strip().rstrip("/") for item in self.allowed_origins.split(",") if item.strip()}
        extras.add(self.public_url)
        extras.update(
            {
                "https://claude.ai",
                "https://www.claude.ai",
                "https://chatgpt.com",
                "https://chat.openai.com",
                "https://gemini.google.com",
                "https://grok.com",
                "https://www.grok.com",
                "https://x.com",
            }
        )
        return extras

    def static_token_server_ids(self) -> set[str]:
        return {item.strip() for item in self.static_token_servers.split(",") if item.strip()}

    def cimd_http_allowed(self) -> bool:
        return self._insecure_cimd_mode() and self.cimd_allow_http

    def cimd_private_allowed(self) -> bool:
        return self._insecure_cimd_mode() and self.cimd_allow_private

    def _insecure_cimd_mode(self) -> bool:
        return self.non_production and not self.cookie_secure

    @property
    def cookie_secure(self) -> bool:
        return self.public_url.startswith("https://") or not self.non_production


def _require_secret(name: str, value: str, min_length: int) -> None:
    stripped = (value or "").strip()
    if not stripped:
        raise ValueError(f"{name} must be set")
    if stripped.lower() in FORBIDDEN_SECRETS or stripped in FORBIDDEN_SECRETS:
        raise ValueError(f"{name} must not use a published default or placeholder")
    if len(stripped) < min_length:
        raise ValueError(f"{name} must be at least {min_length} characters")


def _reject_published_database_password(database_url: str, non_production: bool) -> None:
    parsed = urlparse(database_url)
    if parsed.scheme.startswith("sqlite"):
        return
    password = parsed.password or ""
    if password.lower() in FORBIDDEN_SECRETS or password in FORBIDDEN_SECRETS:
        raise ValueError("CONAUTH_DATABASE_URL must not use a published default database password")
    if not non_production and password and len(password) < MIN_POSTGRES_PASSWORD_LENGTH:
        raise ValueError("CONAUTH_DATABASE_URL password must be at least 16 characters")


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings() -> None:
    get_settings.cache_clear()
