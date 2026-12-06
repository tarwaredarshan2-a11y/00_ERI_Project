"""Live-Mode & Real Telemetry Verification Tests (No Fake Seeded Incidents by Default)."""
from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ["DATABASE_URL"] = "sqlite:///./test_live_mode.db"

from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from app.collectors.local_collectors import (  # noqa: E402
    MONITORED_DIR,
    collect_host_network_snapshot,
    collect_windows_security_logs,
    scan_inbox_directory,
)
from app.database.migrations import run_migrations  # noqa: E402
from app.database.seed import seed_database, seed_replay_scenario_data  # noqa: E402
from app.models.db_models import (  # noqa: E402
    CollectorHealthRecord,
    EndpointDeviceRecord,
    EvidenceRecord,
    IncidentRecord,
    NetworkInterfaceRecord,
)


@pytest.fixture(scope="module")
def live_db():
    db_file = Path("test_live_mode.db")
    if db_file.exists():
        db_file.unlink()
    local_engine = create_engine("sqlite:///./test_live_mode.db", connect_args={"check_same_thread": False})
    LocalSession = sessionmaker(autocommit=False, autoflush=False, bind=local_engine)
    run_migrations(local_engine)
    session = LocalSession()
    seed_database(session, include_replay_data=False)
    try:
        yield session
    finally:
        session.close()
        local_engine.dispose()
        if db_file.exists():
            db_file.unlink()


def test_live_mode_starts_with_zero_fake_incidents_and_real_host_only(live_db) -> None:
    assert live_db.query(IncidentRecord).count() == 0
    assert live_db.query(EvidenceRecord).count() == 0
    devices = live_db.query(EndpointDeviceRecord).all()
    assert len(devices) == 1
    assert devices[0].id.startswith("DEV-")


def test_live_file_drop_in_monitored_dir_is_detected_and_persists_health(live_db) -> None:
    sample_path = MONITORED_DIR / f"live_test_{uuid.uuid4().hex[:6]}.txt"
    sample_path.write_text("Live file test payload https://live-drop-test.xyz/check", encoding="utf-8")
    try:
        res = scan_inbox_directory(live_db, "ORG-001")
        assert res["processed_count"] >= 1
        health = (
            live_db.query(CollectorHealthRecord)
            .filter(CollectorHealthRecord.collector_id == "folder_watcher")
            .first()
        )
        assert health is not None
        assert health.health_state == "connected_collecting"
    finally:
        if sample_path.exists():
            sample_path.unlink()


def test_live_host_network_and_windows_collectors_run_and_record_health(live_db) -> None:
    net_res = collect_host_network_snapshot(live_db, "ORG-001")
    assert net_res["status"] == "ok"
    if os.name == "nt":
        assert live_db.query(NetworkInterfaceRecord).count() >= 1

    win_res = collect_windows_security_logs(live_db, "ORG-001")
    assert win_res["status"] in ("ok", "permission_limited", "unsupported_os")

    health_rows = live_db.query(CollectorHealthRecord).all()
    assert len(health_rows) >= 2


def test_explicit_scenario_replay_loads_on_demand(live_db) -> None:
    added = seed_replay_scenario_data(live_db)
    assert added["incidents_added"] >= 1
    assert live_db.query(IncidentRecord).filter(IncidentRecord.incident_id == "INC-2026-001").first() is not None
