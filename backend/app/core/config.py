"""Application configuration loaded from environment variables."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    """Runtime settings for the ERI FastAPI backend."""

    app_name: str = os.getenv("APP_NAME", "ERI")
    app_env: str = os.getenv("APP_ENV", "development")
    debug: bool = os.getenv("DEBUG", "true").lower() == "true"
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./eri.db")
    secret_key: str = os.getenv("SECRET_KEY", "eri-dev-secret-key-change-in-production")
    token_expire_minutes: int = int(os.getenv("TOKEN_EXPIRE_MINUTES", "720"))
    cors_origins: list[str] = field(
        default_factory=lambda: os.getenv(
            "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
        ).split(",")
    )
    max_upload_size_mb: int = int(os.getenv("MAX_UPLOAD_SIZE_MB", "25"))
    analysis_timeout_seconds: int = int(os.getenv("ANALYSIS_TIMEOUT_SECONDS", "120"))
    quarantine_dir: Path = Path(os.getenv("QUARANTINE_DIR", "./quarantine")).resolve()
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
    monitored_folder_path: Path = Path(os.getenv("MONITORED_FOLDER_PATH", "./ERI-Monitored")).resolve()
    watch_downloads_folder: bool = os.getenv("WATCH_DOWNLOADS_FOLDER", "true").lower() == "true"
    downloads_folder_path: Path = Path(os.getenv("DOWNLOADS_FOLDER_PATH", str(Path.home() / "Downloads"))).resolve()
    operating_mode: str = os.getenv("ERI_OPERATING_MODE", "live")  # live | replay
    seed_demo_data: bool = os.getenv("ERI_SEED_DEMO_DATA", "false").lower() == "true"


settings = Settings()
settings.quarantine_dir.mkdir(parents=True, exist_ok=True)
settings.monitored_folder_path.mkdir(parents=True, exist_ok=True)
