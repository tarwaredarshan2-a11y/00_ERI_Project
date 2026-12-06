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
            ("data_origin", "VARCHAR(32) DEFAULT 'LIVE_DATA'"),
        ],
    )
    _ensure_columns(
        engine,
        "incidents",
        [
            ("investigation_id", "VARCHAR(32)"),
            ("resolution_summary", "TEXT DEFAULT ''"),
        ],
    )
