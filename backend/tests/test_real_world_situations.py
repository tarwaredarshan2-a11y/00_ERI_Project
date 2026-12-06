"""Section 11 Real-World Situation & Operational Resilience Acceptance Tests."""
from __future__ import annotations

import json
import os
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.routes.investigations import cancel_investigation  # noqa: E402
from app.coordinator.orchestrator import orchestrate_event_investigation  # noqa: E402
from app.database.migrations import run_migrations  # noqa: E402
from app.database.seed import seed_database  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.models.db_models import (  # noqa: E402
    AgentTaskRecord,
    EvidenceRecord,
    IncidentRecord,
    InvestigationRecord,
    Organisation,
    User,
)
from collector import eri_collector  # noqa: E402


@pytest.fixture(scope="module")
def rw_db_path() -> Path:
    return Path("test_real_world_11.db")


@pytest.fixture()
def rw_db(rw_db_path: Path):
    if rw_db_path.exists():
        rw_db_path.unlink()
    eng = create_engine(f"sqlite:///./{rw_db_path.name}", connect_args={"check_same_thread": False})
    Sess = sessionmaker(autocommit=False, autoflush=False, bind=eng)
    run_migrations(eng)
    session = Sess()
    seed_database(session, include_replay_data=False)
    if not session.query(Organisation).filter(Organisation.id == "ORG-001").first():
        session.add(Organisation(id="ORG-001", name="Resilience Test Workspace", domain="resilience.invalid"))
    if not session.query(User).filter(User.email == "admin@eri-sec.local").first():
        session.add(
            User(
                email="admin@eri-sec.local",
                full_name="Test Admin",
                password_hash=hash_password("test-admin-password"),
                role="admin",
                organisation_id="ORG-001",
                is_active=True,
            )
        )
    session.commit()
    try:
        yield session, eng
    finally:
        session.close()
        eng.dispose()
        if rw_db_path.exists():
            rw_db_path.unlink()


def test_situation_a_normal_activity_does_not_create_incident(rw_db) -> None:
    """Situation A: Legitimate file download/open records telemetry without false-positive incident."""
    db, _ = rw_db
    res = orchestrate_event_investigation(
        db=db,
        organisation_id="ORG-001",
        event_type="file",
        payload={"filename": "q4_report.txt", "content": b"Quarterly financial summary Q4."},
        source_id="SRC-LOCAL-HOST",
    )
    assert res["primary_finding"]["severity"] == "informational"
    assert res["incident_id"] is None
    assert db.query(IncidentRecord).count() == 0


def test_situation_f_auth_anomaly_correlates_with_network(rw_db) -> None:
    """Situation F & 11.13(4): Multiple failed logins + unusual success triggers Network correlation."""
    db, _ = rw_db
    events = [{"event_type": "auth_fail", "user": "alice@acme-sme.local", "device": "WS-01", "source_ip": "198.51.100.88"}] * 3
    events.append(
        {
            "event_type": "auth_success",
            "user": "alice@acme-sme.local",
            "device": "WS-01",
            "source_ip": "198.51.100.88",
            "dst_ip": "198.51.100.88",
            "dst_port": 443,
        }
    )
    res = orchestrate_event_investigation(
        db=db,
        organisation_id="ORG-001",
        event_type="endpoint_log",
        payload={"events": events},
    )
    assert res["primary_finding"]["severity"] == "high"
    assert any(f["agent_name"] == "network_security" for f in res["followup_findings"])
    assert res["incident_id"] is not None


def test_situation_d_quickshare_missing_file_reports_limitation(rw_db) -> None:
    """Situation D: USB/QuickShare event without accessible file bytes records missing telemetry honestly."""
    db, _ = rw_db
    res = orchestrate_event_investigation(
        db=db,
        organisation_id="ORG-001",
        event_type="endpoint_log",
        payload={
            "events": [
                {
                    "event_type": "usb_quickshare_transfer",
                    "user": "bob@acme-sme.local",
                    "device": "WS-BOB-02",
                    "usb_file_path": "E:\\received_via_quickshare.pdf",
                }
            ]
        },
    )
    inv = db.query(InvestigationRecord).filter(InvestigationRecord.investigation_id == res["investigation_id"]).first()
    missing = json.loads(inv.missing_telemetry_json or "[]")
    assert any("not accessible" in m for m in missing)


def test_collector_offline_buffering_and_investigation_cancel_and_restart(rw_db, rw_db_path: Path, tmp_path: Path) -> None:
    """11.13(6, 11) & 11.5: Collector local buffering, investigation cancellation, and restart persistence."""
    db, _ = rw_db

    # 1. Collector offline buffering
    orig_buf = eri_collector.BUFFER_FILE
    eri_collector.BUFFER_FILE = tmp_path / "test_collector_buf.json"
    try:
        eri_collector._save_buffer([{"device_id": "DEV-TEST", "log_events": [{"event_type": "auth_fail"}]}])
        loaded = eri_collector._load_buffer()
        assert len(loaded) == 1
        assert loaded[0]["device_id"] == "DEV-TEST"
    finally:
        eri_collector.BUFFER_FILE = orig_buf

    # 2. Investigation cancellation
    res = orchestrate_event_investigation(
        db=db,
        organisation_id="ORG-001",
        event_type="network",
        payload={"events": [{"src_ip": "10.0.0.5", "dst_ip": "185.220.101.7", "dst_port": 4444}]},
    )
    inv_id = res["investigation_id"]
    db.add(
        AgentTaskRecord(
            task_id=f"TASK-CAN-{uuid.uuid4().hex[:6]}",
            investigation_id=inv_id,
            organisation_id="ORG-001",
            agent_name="log_analysis",
            task_type="followup_device",
            status="pending",
        )
    )
    db.commit()
    admin = db.query(User).filter(User.email == "admin@eri-sec.local").first()
    cancel_res = cancel_investigation(inv_id, db=db, current_user=admin)
    assert cancel_res["status"] == "CLOSED"
    assert cancel_res["cancelled_tasks"] == 1

    # 3. Application restart persistence check
    eng2 = create_engine(f"sqlite:///./{rw_db_path.name}", connect_args={"check_same_thread": False})
    Sess2 = sessionmaker(autocommit=False, autoflush=False, bind=eng2)
    db2 = Sess2()
    try:
        restored = db2.query(InvestigationRecord).filter(InvestigationRecord.investigation_id == inv_id).first()
        assert restored is not None
        assert restored.status == "CLOSED"
        assert db2.query(EvidenceRecord).filter(EvidenceRecord.investigation_id == inv_id).count() >= 1
    finally:
        db2.close()
        eng2.dispose()
