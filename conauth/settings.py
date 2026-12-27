"""Environment-backed runtime settings."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    public_url: str = Field(default="http://localhost:8080", alias="CONAUTH_PUBLIC_URL")
    admin_password: str = Field(default="change-me", alias="CONAUTH_ADMIN_PASSWORD")
    secret_key: str = Field(default="dev-secret-change-me", alias="CONAUTH_SECRET_KEY")
    database_url: str = Field(
        default="sqlite:///./data/conauth.db",
        alias="CONAUTH_DATABASE_URL",
    )
    config_path: str = Field(default="", alias="CONAUTH_CONFIG")
    static_token: str = Field(default="", alias="CONAUTH_STATIC_TOKEN")
    host: str = Field(default="0.0.0.0", alias="CONAUTH_HOST")
    port: int = Field(default=8080, alias="CONAUTH_PORT")
    access_token_ttl: int = Field(default=3600, alias="CONAUTH_ACCESS_TOKEN_TTL")
    refresh_token_ttl: int = Field(default=60 * 60 * 24 * 30, alias="CONAUTH_REFRESH_TOKEN_TTL")
    auth_code_ttl: int = Field(default=600, alias="CONAUTH_AUTH_CODE_TTL")
    allowed_origins: str = Field(default="", alias="CONAUTH_ALLOWED_ORIGINS")
    cimd_allow_http: bool = Field(default=False, alias="CONAUTH_CIMD_ALLOW_HTTP")
    cimd_allow_private: bool = Field(default=False, alias="CONAUTH_CIMD_ALLOW_PRIVATE")

    @field_validator("public_url")
    @classmethod
    def strip_slash(cls, value: str) -> str:
        return value.rstrip("/")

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

    @property
    def cookie_secure(self) -> bool:
        return self.public_url.startswith("https://")


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings() -> None:
    get_settings.cache_clear()
