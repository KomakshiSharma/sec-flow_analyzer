"""Centralized configuration and safety boundaries for SecFlow Analyzer."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_prefix="SECFLOW_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["development", "production", "test"] = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    auth_mode: Literal["local_dev", "required"] = "local_dev"
    allow_insecure_local_dev_bind: bool = False
    registration_open: bool = True

    jwt_secret_key: str = Field(
        default="dev-only-jwt-secret-key-please-override-in-production-32bytes",
        min_length=32,
    )
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    api_key_pepper: str = Field(
        default="dev-only-api-key-pepper-please-override-in-production-32bytes",
        min_length=32,
    )

    database_url: str = "sqlite:///./data/vulns.db"
    retention_mode: Literal["metadata_only", "full"] = "metadata_only"

    max_payload_bytes: int = 2_097_152
    max_files: int = 100
    max_ast_depth: int = 128
    parse_timeout_seconds: float = 5.0
    scan_timeout_seconds: float = 45.0
    rate_limit_requests_per_minute: int = 120

    llm_provider: Literal["none", "gemini", "openai", "anthropic", "ollama"] = "none"
    llm_model: str = ""
    llm_api_key: str = ""
    llm_base_url: str = ""
    llm_timeout_seconds: float = 20.0

    log_to_stderr: bool = False

    @model_validator(mode="after")
    def validate_security_invariants(self) -> Settings:
        """Prevent accidental insecure binding in local_dev mode."""
        if (
            self.auth_mode == "local_dev"
            and self.host not in {"127.0.0.1", "localhost", "::1"}
            and not self.allow_insecure_local_dev_bind
        ):
            raise ValueError(
                "AUTH_MODE=local_dev cannot bind to a non-loopback host without "
                "SECFLOW_ALLOW_INSECURE_LOCAL_DEV_BIND=true."
            )
        return self

    @property
    def sqlite_path(self) -> Path:
        """Extract local filesystem path from sqlite:/// URL."""
        prefix = "sqlite:///"
        if not self.database_url.startswith(prefix):
            raise ValueError(f"Unsupported database URL for SQLite driver: {self.database_url}")
        raw_path = self.database_url[len(prefix) :]
        return Path(raw_path)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime Settings instance."""
    return Settings()
