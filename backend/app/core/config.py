"""Typed environment-driven application settings using Pydantic Settings v2."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEV_JWT_PLACEHOLDER = "dev-only-change-this-secret-key-before-deployment-0123456789"
_DEV_INGEST_PLACEHOLDER = "dev-ingest-key-change-in-production"


class Settings(BaseSettings):
    """Centralized runtime configuration loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
        protected_namespaces=("settings_",),
    )

    app_env: Literal["development", "test", "staging", "production"] = "development"
    app_name: str = "CloudGuard AI API"
    app_version: str = "1.0.0"
    api_prefix: str = "/api/v1"

    jwt_secret_key: str = Field(default=_DEV_JWT_PLACEHOLDER, min_length=32)
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    access_token_expire_minutes: int = Field(default=30, ge=5, le=1440)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=90)

    ingest_api_key: str = Field(default=_DEV_INGEST_PLACEHOLDER, min_length=16)

    cors_origins: str = "http://localhost:3000,http://localhost:5173,http://127.0.0.1:5173"
    database_path: Path = Path("data/cloudguard.db")

    model_path: str = ""
    model_blend_weight: float = Field(default=0.65, ge=0.0, le=1.0)
    playbooks_path: str = ""

    risk_threshold_medium: float = Field(default=40.0, ge=1.0, le=99.0)
    risk_threshold_high: float = Field(default=70.0, ge=1.0, le=100.0)

    rate_limit_default_per_minute: int = Field(default=240, ge=1)
    rate_limit_auth_per_minute: int = Field(default=20, ge=1)
    rate_limit_ingest_per_minute: int = Field(default=1200, ge=1)

    llm_api_key: str = ""
    llm_model: str = ""

    @field_validator("api_prefix")
    @classmethod
    def _normalize_prefix(cls, value: str) -> str:
        clean = "/" + value.strip("/")
        return "" if clean == "/" else clean

    @model_validator(mode="after")
    def _validate_thresholds_and_prod_secrets(self) -> Settings:
        if self.risk_threshold_high <= self.risk_threshold_medium:
            raise ValueError("risk_threshold_high must exceed risk_threshold_medium")
        if self.app_env in {"staging", "production"}:
            if self.jwt_secret_key == _DEV_JWT_PLACEHOLDER:
                raise ValueError("JWT_SECRET_KEY must be overridden outside development/test")
            if self.ingest_api_key == _DEV_INGEST_PLACEHOLDER:
                raise ValueError("INGEST_API_KEY must be overridden outside development/test")
            if "*" in self.cors_origin_list:
                raise ValueError("Wildcard CORS origins are forbidden in staging/production")
        return self

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance for dependency injection."""
    return Settings()
