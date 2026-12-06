"""Application configuration loaded from environment variables."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[3]
load_dotenv(PROJECT_ROOT / ".env", override=False)


@dataclass(frozen=True)
class Settings:
    """Runtime settings for the ERI FastAPI backend."""

    app_name: str = os.getenv("APP_NAME", "ERI")
    app_env: str = os.getenv("APP_ENV", "development")
    debug: bool = os.getenv("DEBUG", "true").lower() == "true"
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./eri.db")
    secret_key: str = os.getenv("SECRET_KEY", "") or secrets.token_urlsafe(48)
    token_expire_minutes: int = int(os.getenv("TOKEN_EXPIRE_MINUTES", "720"))
    cors_origins: list[str] = field(
        default_factory=lambda: os.getenv(
            "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
        ).split(",")
    )
    max_upload_size_mb: int = int(os.getenv("MAX_UPLOAD_SIZE_MB", "25"))
    analysis_timeout_seconds: int = int(os.getenv("ANALYSIS_TIMEOUT_SECONDS", "120"))
    quarantine_dir: Path = Path(os.getenv("QUARANTINE_DIR") or "./quarantine").resolve()
    smtp_host: str = os.getenv("SMTP_HOST", "")
    smtp_port: int = int(os.getenv("SMTP_PORT", "587"))
    smtp_user: str = os.getenv("SMTP_USER", "")
    smtp_password: str = os.getenv("SMTP_PASSWORD", "")
    smtp_from: str = os.getenv("SMTP_FROM", "")
    imap_host: str = os.getenv("IMAP_HOST", "imap.gmail.com")
    imap_port: int = int(os.getenv("IMAP_PORT", "993"))
    imap_user: str = os.getenv("IMAP_USER", "")
    imap_password: str = os.getenv("IMAP_PASSWORD", "")
    imap_folder: str = os.getenv("IMAP_FOLDER", "INBOX")
    auto_collector_enabled: bool = os.getenv("AUTO_COLLECTOR_ENABLED", "true").lower() == "true"
    auto_collector_interval_seconds: int = int(os.getenv("AUTO_COLLECTOR_INTERVAL_SECONDS", "10"))
    monitored_folder_path: Path = Path(os.getenv("MONITORED_FOLDER_PATH") or "./ERI-Monitored").resolve()
    watch_downloads_folder: bool = os.getenv("WATCH_DOWNLOADS_FOLDER", "false").lower() == "true"
    downloads_folder_path: Path = Path(os.getenv("DOWNLOADS_FOLDER_PATH") or str(Path.home() / "Downloads")).resolve()
    operating_mode: str = os.getenv("ERI_OPERATING_MODE", "live")  # live | replay
    seed_demo_data: bool = os.getenv("ERI_SEED_DEMO_DATA", "false").lower() == "true"
    platform_owner_email: str = os.getenv("PLATFORM_OWNER_EMAIL", "").strip().lower()
    platform_owner_password: str = os.getenv("PLATFORM_OWNER_PASSWORD", "")
    platform_owner_name: str = os.getenv("PLATFORM_OWNER_NAME", "ERI Platform Owner")
    local_data_organisation_id: str = os.getenv("ERI_LOCAL_DATA_ORGANISATION_ID", "").strip()
    endpoint_collector_token: str = os.getenv("ERI_COLLECTOR_TOKEN", "")
    gmail_client_id: str = os.getenv("GOOGLE_CLIENT_ID", "")
    gmail_client_secret: str = os.getenv("GOOGLE_CLIENT_SECRET", "")
    gmail_redirect_uri: str = os.getenv(
        "GMAIL_OAUTH_REDIRECT_URI",
        "http://localhost:8000/api/integrations/gmail/oauth/callback",
    )
    frontend_base_url: str = os.getenv("FRONTEND_BASE_URL", "http://localhost:5173")
    gmail_token_encryption_key: str = os.getenv("GMAIL_TOKEN_ENCRYPTION_KEY", "")
    gmail_poll_interval_seconds: int = int(os.getenv("GMAIL_POLL_INTERVAL_SECONDS", "30"))
    gmail_max_messages_per_poll: int = int(os.getenv("GMAIL_MAX_MESSAGES_PER_POLL", "25"))


settings = Settings()
if settings.app_env.lower() == "production" and not os.getenv("SECRET_KEY"):
    raise RuntimeError("SECRET_KEY must be configured in production.")
if bool(settings.platform_owner_email) != bool(settings.platform_owner_password):
    raise RuntimeError("Set both PLATFORM_OWNER_EMAIL and PLATFORM_OWNER_PASSWORD to bootstrap the platform owner.")
if settings.platform_owner_password and len(settings.platform_owner_password) < 12:
    raise RuntimeError("PLATFORM_OWNER_PASSWORD must be at least 12 characters.")
settings.quarantine_dir.mkdir(parents=True, exist_ok=True)
settings.monitored_folder_path.mkdir(parents=True, exist_ok=True)


def resolve_local_data_organisation_id() -> str:
    """Return the configured local-collector organisation, or ORG-PLATFORM when an owner is configured."""
    if settings.local_data_organisation_id:
        return settings.local_data_organisation_id
    if settings.platform_owner_email:
        return "ORG-PLATFORM"
    return ""
