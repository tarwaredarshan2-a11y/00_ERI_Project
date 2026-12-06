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
# Stop the workspace .env tenant from registering a host in this isolated test.
os.environ["ERI_LOCAL_DATA_ORGANISATION_ID"] = " "

from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from app.collectors.local_collectors import (  # noqa: E402
    MONITORED_DIR,
    _filter_persisted_collector_events,
    _remember_collector_events,
    collect_host_network_snapshot,
    collect_windows_security_logs,
    scan_inbox_directory,
)
from app.database.migrations import run_migrations  # noqa: E402
from app.database.seed import seed_database, seed_replay_scenario_data  # noqa: E402
from app.api.routes.agents import EndpointTelemetryBatch, collector_ingest_batch  # noqa: E402
from app.models.db_models import (  # noqa: E402
    CollectorHealthRecord,
    CollectorEventRecord,
    EndpointDeviceRecord,
    EvidenceRecord,
    IncidentRecord,
    NetworkInterfaceRecord,
    Organisation,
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
    if not session.query(Organisation).filter(Organisation.id == "ORG-001").first():
        session.add(Organisation(id="ORG-001", name="Live Test Workspace", domain="live-test.invalid"))
        session.commit()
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
    assert live_db.query(EndpointDeviceRecord).count() == 0


def test_live_file_drop_in_monitored_dir_is_detected_and_persists_health(live_db) -> None:
    sample_path = MONITORED_DIR / f"live_test_{uuid.uuid4().hex[:6]}.txt"
    sample_path.write_text("Live file test payload https://live-drop-test.xyz/check", encoding="utf-8")
    try:
        res = scan_inbox_directory(live_db, "ORG-001")
        assert res["processed_count"] >= 1
        health = (
            live_db.query(CollectorHealthRecord)
            .filter(CollectorHealthRecord.collector_id == "ORG-001:folder_watcher")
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


def test_collector_event_deduplication_survives_repeated_batches(live_db) -> None:
    event = {
        "record_id": "742",
        "channel": "Security",
        "event_type": "win_event_4625",
        "message": "failed sign-in",
    }
    selected, keys = _filter_persisted_collector_events(
        live_db,
        "ORG-001",
        "host-1",
        "endpoint_log:1.0.0",
        [event, event],
    )
    assert selected == [event]
    assert len(keys) == 1

    _remember_collector_events(
        live_db,
        "ORG-001",
        "host-1",
        "endpoint_log:1.0.0",
        selected,
        keys,
    )
    repeated, repeated_keys = _filter_persisted_collector_events(
        live_db,
        "ORG-001",
        "host-1",
        "endpoint_log:1.0.0",
        [event],
    )
    assert repeated == []
    assert repeated_keys == []
    assert live_db.query(CollectorEventRecord).count() == 1


def test_endpoint_ingestion_reports_duplicate_batches_and_permission_state(live_db) -> None:
    payload = EndpointTelemetryBatch(
        device_id="endpoint-test",
        hostname="endpoint-test",
        permission_status="limited_non_admin",
        collection_errors=["Security log access denied"],
        log_events=[
            {
                "record_id": "991",
                "channel": "Security",
                "event_type": "win_event_4625",
                "message": "failed sign-in",
            }
        ],
    )
    first = collector_ingest_batch(payload, db=live_db, organisation_id="ORG-001")
    second = collector_ingest_batch(payload, db=live_db, organisation_id="ORG-001")

    assert len(first["findings_created"]) == 1
    assert second["findings_created"] == []
    assert second["events_skipped_duplicates"] == 1
    assert second["permission_status"] == "limited_non_admin"
    health = (
        live_db.query(CollectorHealthRecord)
        .filter(CollectorHealthRecord.collector_id == "ORG-001:endpoint_agent")
        .first()
    )
    assert health is not None
    assert health.health_state == "permission_limited"
    assert health.last_error == "Security log access denied"


def test_explicit_scenario_replay_loads_on_demand(live_db) -> None:
    added = seed_replay_scenario_data(live_db)
    assert added["incidents_added"] >= 1
    assert live_db.query(IncidentRecord).filter(IncidentRecord.incident_id == "INC-2026-001").first() is not None


def test_gmail_tenant_isolation_and_org_admin_access(live_db) -> None:
    from datetime import datetime, timedelta, timezone
    from fastapi import HTTPException
    from app.api.routes.gmail import gmail_status, start_gmail_oauth
    from app.core.security import require_roles
    from app.models.db_models import GmailAccountRecord, User

    live_db.add(Organisation(id="ORG-A", name="Org A", domain="org-a.invalid", settings_json="{}"))
    live_db.add(Organisation(id="ORG-B", name="Org B", domain="org-b.invalid", settings_json="{}"))
    live_db.flush()
    admin_a = User(
        email="admin-a@org-a.invalid",
        full_name="Admin A",
        password_hash="pbkdf2_sha256$1$aa$bb",
        role="admin",
        organisation_id="ORG-A",
        is_active=True,
    )
    admin_b = User(
        email="admin-b@org-b.invalid",
        full_name="Admin B",
        password_hash="pbkdf2_sha256$1$aa$bb",
        role="admin",
        organisation_id="ORG-B",
        is_active=True,
    )
    viewer_a = User(
        email="viewer-a@org-a.invalid",
        full_name="Viewer A",
        password_hash="pbkdf2_sha256$1$aa$bb",
        role="viewer",
        organisation_id="ORG-A",
        is_active=True,
    )
    live_db.add_all([admin_a, admin_b, viewer_a])
    live_db.flush()

    live_db.add(
        GmailAccountRecord(
            account_id="GMAIL-ORGA-1",
            organisation_id="ORG-A",
            owner_user_id=admin_a.id,
            email="secops@org-a.invalid",
            access_token_ciphertext="enc",
            refresh_token_ciphertext="enc",
            token_expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            history_id="1001",
            scopes_json='["https://www.googleapis.com/auth/gmail.readonly"]',
            status="connected",
            last_error="",
        )
    )
    live_db.commit()

    status_a = gmail_status(db=live_db, current_user=admin_a)
    status_b = gmail_status(db=live_db, current_user=admin_b)
    assert len(status_a["accounts"]) == 1
    assert status_a["accounts"][0]["email"] == "secops@org-a.invalid"
    assert status_b["accounts"] == []

    checker = require_roles("platform_owner", "admin", "analyst")
    assert checker(admin_a).email == "admin-a@org-a.invalid"
    with pytest.raises(HTTPException) as exc_info:
        checker(viewer_a)
    assert exc_info.value.status_code == 403


def test_resolve_local_data_organisation_id(monkeypatch) -> None:
    from dataclasses import replace
    import app.core.config as cfg

    monkeypatch.setattr(
        cfg,
        "settings",
        replace(cfg.settings, local_data_organisation_id="", platform_owner_email="owner@example.com"),
    )
    assert cfg.resolve_local_data_organisation_id() == "ORG-PLATFORM"
    monkeypatch.setattr(
        cfg,
        "settings",
        replace(cfg.settings, local_data_organisation_id="ORG-CUSTOM", platform_owner_email="owner@example.com"),
    )
    assert cfg.resolve_local_data_organisation_id() == "ORG-CUSTOM"
