"""Application configuration loaded strictly from environment variables.

Never hardcode production secrets. Only explicitly allowlisted public fields
(such as TURNSTILE_SITE_KEY, APP_NAME, PUBLIC_BASE_URL, DATABASE_API_BASE_URL)
may ever be serialized to templates or frontend responses.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Dict, List

from dotenv import load_dotenv

load_dotenv(override=False)


def _bool_env(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def _list_env(name: str, default: List[str] | None = None) -> List[str]:
    raw = os.getenv(name, "")
    items = [part.strip() for part in raw.split(",") if part.strip()]
    return items if items else (default or [])


@dataclass(frozen=True)
class Settings:
    python_version: str
    app_env: str
    app_name: str
    public_base_url: str
    database_api_base_url: str
    debug: bool

    # Secrets (NEVER expose outside backend)
    session_secret: str
    master_encryption_key: str
    master_encryption_key_id: str
    master_encryption_key_previous: str
    token_hash_secret: str

    # 3 Management Turso DBs
    turso_auth_db_url: str
    turso_auth_db_token: str
    turso_billing_db_url: str
    turso_billing_db_token: str
    turso_system_db_url: str
    turso_system_db_token: str

    # Optional initial owner bootstrap
    bootstrap_owner_email: str
    bootstrap_owner_password: str

    # Telegram
    telegram_bot_token: str
    telegram_webhook_secret: str
    telegram_bot_username: str

    # VietQR & Bank API
    bank_api_url: str
    bank_api_token: str
    bank_account_number: str
    bank_account_name: str
    bank_id: str

    # Cloudflare Turnstile & Origin Protection
    turnstile_site_key: str
    turnstile_secret_key: str
    origin_auth_secret: str
    trusted_proxy_enabled: bool
    cors_allowed_origins: List[str] = field(default_factory=list)

    # Scheduler
    scheduler_secret: str = ""

    # Backup Storage (S3/R2 compatible)
    backup_storage_endpoint: str = ""
    backup_storage_access_key: str = ""
    backup_storage_secret_key: str = ""
    backup_storage_bucket: str = ""
    backup_storage_region: str = "auto"
    backup_retention_hours: int = 72

    # Business config
    free_plan_enabled: bool = True
    free_plan_storage_mb: int = 36
    free_plan_duration_days: int = 7
    max_upload_mb: int = 2048

    # Local SQLite fallback directory (development / test only; never relied upon for Render prod)
    local_dev_sqlite_dir: str = ""

    # Resource & safety limits tuned for Render Free (512MB RAM)
    max_request_body_bytes: int = 25 * 1024 * 1024  # 25 MB HTTP JSON/upload ceiling per request
    max_gateway_sql_bytes: int = 256 * 1024         # 256 KB max SQL statement
    max_gateway_batch_size: int = 25                # Max statements per batch
    max_gateway_result_rows: int = 5000             # Max rows returned per query
    max_gateway_result_bytes: int = 5 * 1024 * 1024 # 5 MB max serialized query response
    max_gateway_query_timeout_s: float = 10.0       # Query timeout
    max_concurrent_queries_global: int = 40         # Global concurrency cap
    max_concurrent_queries_per_user: int = 6        # Per-user concurrency cap
    http_pool_max_connections: int = 40
    http_pool_max_keepalive: int = 16
    telegram_max_direct_upload_bytes: int = 42 * 1024 * 1024  # Safe margin below Telegram 50MB Bot API upload cap
    telegram_max_direct_download_bytes: int = 18 * 1024 * 1024  # Safe margin below Telegram 20MB Bot API download cap
    backup_chunk_size_bytes: int = 15 * 1024 * 1024  # 15 MB encrypted chunks when splitting for Telegram

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() == "production"

    @property
    def is_testing(self) -> bool:
        return self.app_env.lower() == "test"

    def public_config(self) -> Dict[str, object]:
        """Return ONLY explicitly safe public settings for frontend hydration."""
        return {
            "app_name": self.app_name,
            "public_base_url": self.public_base_url,
            "database_api_base_url": self.database_api_base_url,
            "turnstile_site_key": self.turnstile_site_key,
            "telegram_bot_username": self.telegram_bot_username,
            "free_plan_storage_mb": self.free_plan_storage_mb,
            "free_plan_duration_days": self.free_plan_duration_days,
            "backup_retention_hours": self.backup_retention_hours,
            "max_upload_mb": self.max_upload_mb,
            "timezone": "Asia/Ho_Chi_Minh",
        }

    def secret_values_for_scrubbing(self) -> List[str]:
        """Values that MUST be redacted from all structured logs."""
        candidates = [
            self.session_secret,
            self.master_encryption_key,
            self.master_encryption_key_previous,
            self.token_hash_secret,
            self.turso_auth_db_token,
            self.turso_billing_db_token,
            self.turso_system_db_token,
            self.telegram_bot_token,
            self.telegram_webhook_secret,
            self.bank_api_token,
            self.turnstile_secret_key,
            self.origin_auth_secret,
            self.scheduler_secret,
            self.backup_storage_access_key,
            self.backup_storage_secret_key,
            self.bootstrap_owner_password,
        ]
        return [v for v in candidates if v and len(v) >= 8 and not v.startswith("CHANGE_ME")]


def load_settings() -> Settings:
    app_env = os.getenv("APP_ENV", "development").strip().lower()
    debug = _bool_env("DEBUG", default=False)
    if app_env == "production":
        # Enforce debug=False in production regardless of accidental misconfiguration
        debug = False

    def _secret_or_ephemeral(env_name: str) -> str:
        val = os.getenv(env_name, "").strip()
        if val:
            return val
        if app_env == "production":
            # In production, keep empty so startup health/security validator warns loudly
            # while never falling back to a predictable hardcoded secret.
            return ""
        # Ephemeral random per-process dev/test fallback
        return secrets.token_urlsafe(32)

    public_base = os.getenv("PUBLIC_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
    db_api_base = os.getenv("DATABASE_API_BASE_URL", public_base).rstrip("/")
    cors_origins = _list_env("CORS_ALLOWED_ORIGINS", [public_base, db_api_base])

    local_dir = os.getenv("LOCAL_DEV_SQLITE_DIR", "").strip()
    if not local_dir and app_env != "production":
        local_dir = str((Path.cwd() / "local_data").resolve())

    return Settings(
        python_version=os.getenv("PYTHON_VERSION", "3.11.9"),
        app_env=app_env,
        app_name=os.getenv("APP_NAME", "DATARIN").strip() or "DATARIN",
        public_base_url=public_base,
        database_api_base_url=db_api_base,
        debug=debug,
        session_secret=_secret_or_ephemeral("SESSION_SECRET"),
        master_encryption_key=_secret_or_ephemeral("MASTER_ENCRYPTION_KEY"),
        master_encryption_key_id=os.getenv("MASTER_ENCRYPTION_KEY_ID", "k1").strip() or "k1",
        master_encryption_key_previous=os.getenv("MASTER_ENCRYPTION_KEY_PREVIOUS", "").strip(),
        token_hash_secret=_secret_or_ephemeral("TOKEN_HASH_SECRET"),
        turso_auth_db_url=os.getenv("TURSO_AUTH_DB_URL", "").strip(),
        turso_auth_db_token=os.getenv("TURSO_AUTH_DB_TOKEN", "").strip(),
        turso_billing_db_url=os.getenv("TURSO_BILLING_DB_URL", "").strip(),
        turso_billing_db_token=os.getenv("TURSO_BILLING_DB_TOKEN", "").strip(),
        turso_system_db_url=os.getenv("TURSO_SYSTEM_DB_URL", "").strip(),
        turso_system_db_token=os.getenv("TURSO_SYSTEM_DB_TOKEN", "").strip(),
        bootstrap_owner_email=os.getenv("BOOTSTRAP_OWNER_EMAIL", "").strip(),
        bootstrap_owner_password=os.getenv("BOOTSTRAP_OWNER_PASSWORD", "").strip(),
        telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", "").strip(),
        telegram_webhook_secret=os.getenv("TELEGRAM_WEBHOOK_SECRET", "").strip(),
        telegram_bot_username=os.getenv("TELEGRAM_BOT_USERNAME", "DatarinCloudBot").strip(),
        bank_api_url=os.getenv("BANK_API_URL", "").strip(),
        bank_api_token=os.getenv("BANK_API_TOKEN", "").strip(),
        bank_account_number=os.getenv("BANK_ACCOUNT_NUMBER", "").strip(),
        bank_account_name=os.getenv("BANK_ACCOUNT_NAME", "").strip(),
        bank_id=os.getenv("BANK_ID", "970422").strip(),
        turnstile_site_key=os.getenv("TURNSTILE_SITE_KEY", "").strip(),
        turnstile_secret_key=os.getenv("TURNSTILE_SECRET_KEY", "").strip(),
        origin_auth_secret=os.getenv("ORIGIN_AUTH_SECRET", "").strip(),
        trusted_proxy_enabled=_bool_env("TRUSTED_PROXY_ENABLED", default=True),
        cors_allowed_origins=list(dict.fromkeys(cors_origins)),
        scheduler_secret=os.getenv("SCHEDULER_SECRET", "").strip(),
        backup_storage_endpoint=os.getenv("BACKUP_STORAGE_ENDPOINT", "").strip(),
        backup_storage_access_key=os.getenv("BACKUP_STORAGE_ACCESS_KEY", "").strip(),
        backup_storage_secret_key=os.getenv("BACKUP_STORAGE_SECRET_KEY", "").strip(),
        backup_storage_bucket=os.getenv("BACKUP_STORAGE_BUCKET", "").strip(),
        backup_storage_region=os.getenv("BACKUP_STORAGE_REGION", "auto").strip() or "auto",
        backup_retention_hours=max(72, _int_env("BACKUP_RETENTION_HOURS", 72)),
        free_plan_enabled=_bool_env("FREE_PLAN_ENABLED", default=True),
        free_plan_storage_mb=_int_env("FREE_PLAN_STORAGE_MB", 36),
        free_plan_duration_days=_int_env("FREE_PLAN_DURATION_DAYS", 7),
        max_upload_mb=_int_env("MAX_UPLOAD_MB", 2048),
        local_dev_sqlite_dir=local_dir,
    )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return load_settings()
