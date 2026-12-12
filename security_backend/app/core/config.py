"""Validated configuration with production secret & HTTPS enforcement."""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

# pyrefly: ignore[missing-import]
from pydantic import Field, model_validator

# pyrefly: ignore[missing-import]
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_env: Literal["development", "staging", "production", "test"] = "development"
    app_name: str = "UptoSkills AI Security Gateway"
    app_version: str = "1.0.0"

    require_https: bool = False
    log_file_path: str = "logs/security_gateway.jsonl"
    allowed_origins: str = (
        "https://uptoskill-ai-chatbot.vercel.app,https://uptoskills.com,"
        "http://localhost:5173,http://127.0.0.1:5173"
    )

    uptoskills_auth_me_url: str = "https://uptoskill-ai-chatbot.vercel.app/api/auth/me"
    auth_verify_timeout_seconds: float = 5.0
    auth_cache_ttl_seconds: int = 60
    uptoskills_shared_jwt_secret: str = Field(default="", repr=False)
    auth_allow_local_dev_jwt: bool = True

    gateway_signing_secret: str = Field(
        default="dev-only-change-me-32-bytes-minimum-secret-key",
        min_length=32,
        repr=False,
    )
    field_encryption_key: str = Field(default="", repr=False)

    database_url: str = "sqlite+aiosqlite:///./uptoskills_security.db"
    postgres_pool_size: int = 20
    postgres_max_overflow: int = 10
    postgres_pool_recycle_seconds: int = 1800
    postgres_command_timeout_seconds: float = 15.0
    postgres_ssl_mode: Literal["disable", "require", "verify-ca", "verify-full"] = "disable"

    redis_url: str = "redis://localhost:6379/0"
    redis_allow_memory_fallback: bool = True
    redis_socket_timeout_seconds: float = 1.0
    redis_health_check_interval: int = 30
    redis_ssl_cert_reqs: Literal["none", "optional", "required"] = "none"

    llm_primary_provider: Literal["gemini", "openai", "local"] = "gemini"
    gemini_api_key: str = Field(default="", repr=False)
    gemini_model: str = "gemini-2.5-flash"
    openai_api_key: str = Field(default="", repr=False)
    openai_model: str = "gpt-4o-mini"
    openai_base_url: str = "https://api.openai.com/v1"
    llm_timeout_seconds: float = 20.0

    rate_limit_chat_per_minute: int = 25
    rate_limit_upload_per_minute: int = 10
    rate_limit_voice_per_minute: int = 10
    max_concurrent_ai_requests_per_actor: int = 3
    duplicate_prompt_window_seconds: int = 10
    per_user_daily_token_quota: int = 25_000
    max_message_chars: int = 2000
    max_history_turns: int = 6
    max_upload_bytes: int = 10 * 1024 * 1024
    daily_token_budget: int = 250_000
    voice_max_duration_seconds: int = 900
    voice_silence_timeout_seconds: int = 45
    retain_raw_audio: bool = False

    # Password Policy & Reset Governance (NIST SP 800-63B / OWASP ASVS)
    password_min_length: int = 12
    password_max_length: int = 128
    password_reset_ttl_minutes: int = 15
    password_reset_max_attempts: int = 5
    password_reset_webhook_url: str = Field(default="", repr=False)
    intern_code_regex: str = r"^USINT20\d{2}(?!0{9})\d{9}$"
    verify_email_dns_mx: bool = True

    # Data Privacy & Retention Windows (Days / Hours)
    retention_conversations_days: int = 90
    retention_soft_deleted_grace_days: int = 7
    retention_security_events_days: int = 180
    retention_usage_ledger_days: int = 365
    retention_reset_tokens_hours: int = 24

    allowed_external_domains: str = (
        "uptoskill-ai-chatbot.vercel.app,uptoskills.com,gateway.uptoskills.com"
    )

    @model_validator(mode="after")
    def _enforce_production_security(self) -> "Settings":
        # Normalize cloud managed PostgreSQL URIs (Render/Neon/Supabase/Heroku) to asyncpg
        raw_db = self.database_url.strip()
        if raw_db.startswith("postgres://"):
            self.database_url = "postgresql+asyncpg://" + raw_db[len("postgres://") :]
        elif raw_db.startswith("postgresql://") and "+asyncpg" not in raw_db:
            self.database_url = "postgresql+asyncpg://" + raw_db[len("postgresql://") :]

        # asyncpg does not accept ?sslmode=... query arg directly; map cleanly to postgres_ssl_mode
        if "sslmode=require" in self.database_url.lower():
            if self.postgres_ssl_mode == "disable":
                self.postgres_ssl_mode = "require"
            self.database_url = self.database_url.replace("?sslmode=require", "").replace("&sslmode=require", "")

        if self.app_env == "production":
            lowered_secret = self.gateway_signing_secret.lower()
            if any(p in lowered_secret for p in ("dev-only-change-me", "replace-with-", "change-this-", "change_me")):
                raise ValueError("GATEWAY_SIGNING_SECRET must be changed from template placeholder in production")
            if not self.require_https:
                raise ValueError("REQUIRE_HTTPS must be true in production")
            if self.auth_allow_local_dev_jwt:
                raise ValueError("AUTH_ALLOW_LOCAL_DEV_JWT must be false in production (SR-09)")
            if self.redis_allow_memory_fallback:
                raise ValueError("REDIS_ALLOW_MEMORY_FALLBACK must be false in production (SR-18)")
            if self.database_url.strip().lower().startswith("sqlite"):
                raise ValueError("SQLite is forbidden in production; use PostgreSQL (SR-18)")
            if not self.redis_url.strip().lower().startswith(("redis://", "rediss://")):
                raise ValueError("REDIS_URL must use redis:// or rediss:// in production (SR-18)")
            if not self.uptoskills_auth_me_url.strip().lower().startswith("https://"):
                raise ValueError("UPTOSKILLS_AUTH_ME_URL must use HTTPS in production (SR-09)")
            if not self.openai_base_url.strip().lower().startswith("https://"):
                raise ValueError("OPENAI_BASE_URL must use HTTPS in production")
            for origin in self.cors_origins_list:
                if not origin.startswith("https://"):
                    raise ValueError(f"Insecure non-HTTPS CORS origin in production: {origin}")
        return self

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]

    @property
    def allowlisted_domains_set(self) -> set[str]:
        return {d.strip().lower() for d in self.allowed_external_domains.split(",") if d.strip()}


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
