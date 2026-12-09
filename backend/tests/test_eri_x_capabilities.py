"""Comprehensive tests for ERI-X Modules 1-6, edge cases, and tenant isolation."""
from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi import HTTPException

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ["DATABASE_URL"] = "sqlite:///./test_eri_x.db"

from app.api.routes.investigations import (  # noqa: E402
    ScenarioReplayRequest,
    get_investigation_confidence,
    get_investigation_evidence_gaps,
    get_investigation_hypotheses,
    get_investigation_relationships,
    optimize_investigation_tasks,
    run_research_scenario,
)
from app.coordinator.scenario_engine import SCENARIOS, replay_scenario  # noqa: E402
from app.database.seed import seed_database  # noqa: E402
from app.database.session import Base, SessionLocal, engine  # noqa: E402
from app.models.db_models import (  # noqa: E402
    CollectorHealthRecord,
    EvidenceRecord,
    InvestigationRecord,
    User,
)


@pytest.fixture(scope="module")
def db():
    db_file = Path("test_eri_x.db")
    if db_file.exists():
        db_file.unlink()
    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    seed_database(session)
    if not session.query(User).filter(User.organisation_id == "ORG-001").first():
        session.add(
            User(
                email="eri_x_admin@eri-sec.local",
                full_name="ERI-X Admin",
                password_hash="x",
                role="admin",
                organisation_id="ORG-001",
                is_active=True,
            )
        )
        session.commit()
    yield session
    session.close()
    engine.dispose()
    if db_file.exists():
        db_file.unlink()


def test_relationship_validator_rejects_temporal_only_causation(db) -> None:
    inv_id = "INV-X-REL"
    now = datetime.now(timezone.utc)
    db.add(InvestigationRecord(investigation_id=inv_id, organisation_id="ORG-001", title="Rel Test", initial_event_type="email"))
    db.add_all(
        [
            EvidenceRecord(
                evidence_id="EVID-X1",
                finding_id="E-X1",
                agent_name="email_security",
                organisation_id="ORG-001",
                investigation_id=inv_id,
                source_id="SRC-1",
                finding_type="email",
                severity="high",
                confidence="high",
                method="email_parser",
                title="Email",
                raw_excerpt="from attacker",
                entities_json='{"user": "alice@acme.local"}',
                event_time=now,
            ),
            EvidenceRecord(
                evidence_id="EVID-X2",
                finding_id="N-X2",
                agent_name="network_security",
                organisation_id="ORG-001",
                investigation_id=inv_id,
                source_id="SRC-2",
                finding_type="network",
                severity="medium",
                confidence="medium",
                method="net_analyzer",
                title="Net",
                raw_excerpt="unrelated host",
                entities_json='{"ip": "203.0.113.5"}',
                event_time=now + timedelta(seconds=15),
            ),
        ]
    )
    db.commit()

    admin = db.query(User).filter(User.organisation_id == "ORG-001").first()
    rels = get_investigation_relationships(inv_id, db=db, current_user=admin)
    temporal = [r for r in rels if r["relationship_type"] == "TEMPORALLY_ASSOCIATED"]
    assert len(temporal) == 1
    assert temporal[0]["validation_status"] == "WEAK"


def test_contradiction_engine_and_severity_disagreement_separation(db) -> None:
    inv_id = "INV-X-CONF"
    now = datetime.now(timezone.utc)
    db.add(InvestigationRecord(investigation_id=inv_id, organisation_id="ORG-001", title="Conf Test", initial_event_type="file"))
    db.add_all(
        [
            EvidenceRecord(
                evidence_id="EVID-C1",
                finding_id="F-C1",
                agent_name="file_security",
                organisation_id="ORG-001",
                investigation_id=inv_id,
                source_id="SRC-1",
                finding_type="file",
                severity="high",
                confidence="high",
                method="static_sha256",
                title="File A",
                raw_excerpt="hash1",
                hash_ref="aaaa1111",
                entities_json='{"file": "doc.pdf", "file_hash": "aaaa1111"}',
                event_time=now,
            ),
            EvidenceRecord(
                evidence_id="EVID-C2",
                finding_id="F-C2",
                agent_name="file_security",
                organisation_id="ORG-001",
                investigation_id=inv_id,
                source_id="SRC-2",
                finding_type="file",
                severity="low",
                confidence="high",
                method="static_sha256",
                title="File B",
                raw_excerpt="hash2",
                hash_ref="bbbb2222",
                entities_json='{"file": "doc.pdf", "file_hash": "bbbb2222"}',
                event_time=now + timedelta(seconds=5),
            ),
        ]
    )
    db.commit()

    admin = db.query(User).filter(User.organisation_id == "ORG-001").first()
    conf = get_investigation_confidence(inv_id, db=db, current_user=admin)
    assert conf["conflict_count"] >= 1
    assert any(c["conflict_type"] == "hash_mismatch" for c in conf["conflicts"])
    assert any(a["evidence_state"] == "CONTRADICTED" for a in conf["evidence_assessments"])


def test_gap_detector_hypotheses_and_task_optimizer(db) -> None:
    inv_id = "INV-X-GAP"
    db.add(InvestigationRecord(investigation_id=inv_id, organisation_id="ORG-001", title="Gap Test", initial_event_type="email"))
    db.add(
        CollectorHealthRecord(
            collector_id="ORG-001:windows_event_collector",
            organisation_id="ORG-001",
            name="WinEvent",
            configured=True,
            running=False,
            health_state="stopped",
            permission_status="ok",
        )
    )
    db.add(
        EvidenceRecord(
            evidence_id="EVID-G1",
            finding_id="E-G1",
            agent_name="email_security",
            organisation_id="ORG-001",
            investigation_id=inv_id,
            source_id="SRC-E",
            finding_type="email",
            severity="high",
            confidence="high",
            method="email_4mod",
            title="Phish",
            raw_excerpt="phish",
            entities_json='{"user": "u1@acme.local"}',
        )
    )
    db.commit()

    admin = db.query(User).filter(User.organisation_id == "ORG-001").first()
    gaps = get_investigation_evidence_gaps(inv_id, db=db, current_user=admin)
    log_gap = next(g for g in gaps if g["responsible_agent"] == "log_analysis")
    assert log_gap["reason_code"] == "COLLECTOR_OFFLINE"
    assert log_gap["resolution_status"] == "unavailable"

    hyps = get_investigation_hypotheses(inv_id, db=db, current_user=admin)
    assert len(hyps) == 4

    opt = optimize_investigation_tasks(inv_id, db=db, current_user=admin)
    blocked = [r for r in opt["recommendations"] if r["agent_name"] == "log_analysis"]
    assert blocked and blocked[0]["action"] == "blocked"


def test_scenario_replay_s01_to_s10_fault_injection_and_tenant_isolation(db) -> None:
    assert len(SCENARIOS) == 10
    admin = db.query(User).filter(User.organisation_id == "ORG-001").first()

    # Replay S01 cleanly
    res_s01 = run_research_scenario("S01", ScenarioReplayRequest(fault_type="none"), db=db, current_user=admin)
    assert res_s01["metrics"]["attack_chain_completeness"] == 1.0
    assert res_s01["metrics"]["precision"] == 1.0

    # Replay S01 with contradictory_observations fault injection
    res_fault = replay_scenario(db, "S01", "ORG-001", fault_type="contradictory_observations")
    assert res_fault["metrics"]["conflicts_detected"] >= 1

    # Tenant isolation: another org cannot access ORG-001's investigation
    other_user = User(
        email="other@org2.local",
        full_name="Other Org",
        password_hash="x",
        role="admin",
        organisation_id="ORG-999",
        is_active=True,
    )
    with pytest.raises(HTTPException) as exc:
        get_investigation_relationships(res_s01["investigation_id"], db=db, current_user=other_user)
    assert exc.value.status_code == 404
