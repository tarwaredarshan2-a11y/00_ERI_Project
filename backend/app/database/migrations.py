"""Non-destructive SQLite / SQLAlchemy schema migration runner for ERI."""
from __future__ import annotations

from sqlalchemy import Engine, inspect, text

import app.models.db_models  # noqa: F401
from app.database.session import Base


def _ensure_columns(engine: Engine, table_name: str, columns: list[tuple[str, str]]) -> None:
    insp = inspect(engine)
    if not insp.has_table(table_name):
        return
    existing = {col["name"] for col in insp.get_columns(table_name)}
    with engine.begin() as conn:
        for col_name, ddl_type in columns:
            if col_name not in existing:
                conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {ddl_type}"))


def run_migrations(engine: Engine) -> None:
    """Create any missing tables and add additive columns to existing tables safely."""
    Base.metadata.create_all(bind=engine)
    _ensure_columns(
        engine,
        "evidence",
        [
            ("investigation_id", "VARCHAR(32)"),
            ("task_id", "VARCHAR(32)"),
            ("analysis_status", "VARCHAR(32) DEFAULT 'completed'"),
            ("data_origin", "VARCHAR(32) DEFAULT 'RECORDED'"),
        ],
    )
    _ensure_columns(
        engine,
        "security_events",
        [("data_origin", "VARCHAR(24) DEFAULT 'RECORDED'")],
    )
    _ensure_columns(
        engine,
        "access_requests",
        [
            ("requested_org_description", "TEXT DEFAULT ''"),
            ("intended_use", "TEXT DEFAULT ''"),
            ("team_size", "INTEGER"),
            ("owner_notification_status", "VARCHAR(24) DEFAULT 'not_configured'"),
            ("owner_notification_error", "TEXT DEFAULT ''"),
            ("applicant_notification_status", "VARCHAR(24) DEFAULT 'not_sent'"),
            ("applicant_notification_error", "TEXT DEFAULT ''"),
            ("review_reason", "TEXT DEFAULT ''"),
        ],
    )
    _ensure_columns(engine, "email_otps", [("attempt_count", "INTEGER DEFAULT 0")])
    _ensure_columns(
        engine,
        "collector_health",
        [("organisation_id", "VARCHAR(32) DEFAULT 'ORG-001'")],
    )
    _ensure_columns(
        engine,
        "integrations",
        [("organisation_id", "VARCHAR(32) DEFAULT 'ORG-001'")],
    )
    with engine.begin() as conn:
        if inspect(engine).has_table("evidence"):
            conn.execute(
                text("UPDATE evidence SET data_origin = 'RECORDED' WHERE data_origin IS NULL OR data_origin = 'LIVE_DATA'")
            )
        if inspect(engine).has_table("users"):
            conn.execute(
                text(
                    "UPDATE users SET is_active = 0 "
                    "WHERE email IN ('admin@eri-sec.local', 'analyst@eri-sec.local')"
                )
            )
        if inspect(engine).has_table("integrations"):
            conn.execute(
                text(
                    "UPDATE integrations SET status = 'recorded_demo', last_sync = NULL "
                    "WHERE id IN ('INT-ZEEK', 'INT-SYSMON', 'INT-AUDITD')"
                )
            )
    _ensure_columns(
        engine,
        "incidents",
        [
            ("investigation_id", "VARCHAR(32)"),
            ("resolution_summary", "TEXT DEFAULT ''"),
        ],
    )
    _ensure_columns(
        engine,
        "gmail_accounts",
        [
            ("scopes_json", "TEXT DEFAULT '[]'"),
            ("last_message_id", "VARCHAR(128) DEFAULT ''"),
            ("messages_processed_total", "INTEGER DEFAULT 0"),
        ],
    )
    _ensure_columns(
        engine,
        "gmail_messages",
        [("content_hash", "VARCHAR(64)")],
    )
