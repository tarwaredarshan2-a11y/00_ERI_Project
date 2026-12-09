from __future__ import annotations

import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi import HTTPException

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("DATABASE_URL", f"sqlite:///{BACKEND_DIR / 'test_eri_x.db'}")

from app.api.routes.investigations import (  # noqa: E402
    OptimizeTasksRequest,
    _require_investigation,
    optimize_investigation_tasks,
)
from app.coordinator.confidence_engine import evaluate_evidence_reliability_and_conflicts  # noqa: E402
from app.coordinator.gap_detector import detect_evidence_gaps  # noqa: E402
from app.coordinator.hypothesis_engine import generate_and_rank_hypotheses  # noqa: E402
from app.coordinator.relationship_validator import validate_investigation_relationships  # noqa: E402
from app.coordinator.scenario_engine import replay_scenario  # noqa: E402
from app.database.session import Base, SessionLocal, engine  # noqa: E402
from app.models.db_models import (  # noqa: E402
    AgentTaskRecord,
    AuditEventRecord,
    CollectorHealthRecord,
    EvidenceRecord,
    InvestigationRecord,
    User,
)


@pytest.fixture(autouse=True)
def reset_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _create_inv(db, inv_id: str, org_id: str = "ORG-TEST", initial_type: str = "email") -> None:
    db.add(
        InvestigationRecord(
            investigation_id=inv_id,
            organisation_id=org_id,
            title=f"Test {inv_id}",
            initial_event_type=initial_type,
            status="INVESTIGATING",
            created_at=_now(),
            updated_at=_now(),
        )
    )


def _add_ev(
    db,
    inv_id: str,
    agent_name: str,
    org_id: str = "ORG-TEST",
    device_id: str | None = None,
    user_id: str | None = None,
    file_hash: str | None = None,
    risk_score: float = 0.7,
    summary: str = "Test finding",
    indicators: dict | None = None,
) -> str:
    ev_id = f"EV-{uuid.uuid4().hex[:8].upper()}"
    entities = dict(indicators or {})
    if device_id:
        entities.setdefault("device", device_id)
    if user_id:
        entities.setdefault("user", user_id)
    if file_hash:
        hashes = list(entities.get("hashes", []) or [])
        if file_hash not in hashes:
            hashes.append(file_hash)
        entities["hashes"] = hashes

    db.add(
        EvidenceRecord(
            evidence_id=ev_id,
            finding_id=f"FND-{ev_id}",
            organisation_id=org_id,
            investigation_id=inv_id,
            source_id=f"SRC-{agent_name}",
            agent_name=agent_name,
            finding_type=agent_name,
            data_origin="TEST",
            title=summary,
            summary=summary,
            severity="high" if risk_score >= 0.6 else "low",
            confidence="high" if risk_score >= 0.6 else "medium",
            entities_json=json.dumps(entities),
            hash_ref=file_hash,
            event_time=_now(),
            observed_at=_now(),
        )
    )
    return ev_id


def test_false_relationship_rejection_same_domain_and_temporal():
    with SessionLocal() as db:
        inv_id = "INV-REL-01"
        _create_inv(db, inv_id, initial_type="email")
        _add_ev(
            db,
            inv_id,
            "email_security",
            indicators={"domain": "evil-example.xyz"},
            summary="Email mentions evil-example.xyz",
        )
        _add_ev(
            db,
            inv_id,
            "file_security",
            indicators={"domain": "evil-example.xyz"},
            summary="File string contains evil-example.xyz",
        )
        db.commit()

        rels = validate_investigation_relationships(db, inv_id, "ORG-TEST")
        assert not any(
            r["relationship_type"] == "CONNECTED_TO" and r["validation_status"] == "VALIDATED"
            for r in rels
        )
        assert any(
            r["relationship_type"] == "MENTIONED_DOMAIN" and r["validation_status"] == "WEAK"
            for r in rels
        )


def test_device_attribution_vs_user_association():
    with SessionLocal() as db:
        inv_id = "INV-USER-01"
        _create_inv(db, inv_id, initial_type="email")
        _add_ev(db, inv_id, "email_security", user_id="alex", device_id=None)
        _add_ev(db, inv_id, "log_analysis", user_id="alex", device_id="WS-ALEX-01")
        db.commit()

        rels = validate_investigation_relationships(db, inv_id, "ORG-TEST")
        assert not any(
            r["relationship_type"] == "OBSERVED_ON" and r["validation_status"] == "VALIDATED"
            for r in rels
        )
        assert any(
            r["relationship_type"] == "ASSOCIATED_WITH_USER" and r["validation_status"] == "WEAK"
            for r in rels
        )


def test_process_execution_attribution():
    with SessionLocal() as db:
        inv_id = "INV-EXEC-01"
        _create_inv(db, inv_id, initial_type="file")
        sha = "a" * 64
        _add_ev(
            db,
            inv_id,
            "file_security",
            device_id="PC-FIN-04",
            file_hash=sha,
            indicators={"file": "payload.exe", "sha256": sha},
        )
        _add_ev(
            db,
            inv_id,
            "log_analysis",
            device_id="PC-FIN-04",
            file_hash=sha,
            summary="outlook.exe -> payload.exe (PID 4412)",
            indicators={"process": "payload.exe", "pid": 4412, "sha256": sha},
        )
        db.commit()

        rels = validate_investigation_relationships(db, inv_id, "ORG-TEST")
        assert any(
            r["relationship_type"] == "EXECUTED_BY" and r["validation_status"] == "VALIDATED"
            for r in rels
        )


def test_context_aware_evidence_gaps():
    with SessionLocal() as db:
        inv_id = "INV-GAP-01"
        _create_inv(db, inv_id, initial_type="file")
        _add_ev(db, inv_id, "file_security", risk_score=0.2, summary="Clean installer MSI")
        db.commit()

        gaps = detect_evidence_gaps(db, inv_id, "ORG-TEST")
        by_agent = {g["responsible_agent"]: g for g in gaps}
        assert by_agent["file_security"]["resolution_status"] == "resolved"
        assert by_agent["email_security"]["resolution_status"] == "not_applicable"
        assert by_agent["email_security"]["reason_code"] == "SOURCE_NOT_APPLICABLE"


def test_collector_state_isolation_in_scenario_replay():
    with SessionLocal() as db:
        db.add(
            CollectorHealthRecord(
                collector_id="COL-WIN-01",
                organisation_id="ORG-TEST",
                name="windows_event_log",
                running=True,
                health_state="online",
                last_heartbeat=_now(),
                last_success=_now(),
            )
        )
        db.commit()

        res = replay_scenario(db, "S01", "ORG-TEST", fault_type="collector_outage")
        assert res["metrics"]["isolated_collector_fault"] is True
        assert res["metrics"]["open_gaps"] >= 1

        col = (
            db.query(CollectorHealthRecord)
            .filter(CollectorHealthRecord.name == "windows_event_log")
            .first()
        )
        assert col is not None
        assert col.running is True
        assert col.health_state == "online"


def test_hypothesis_id_stability_and_audit_history():
    with SessionLocal() as db:
        inv_id = "INV-HYP-01"
        _create_inv(db, inv_id, initial_type="email")
        _add_ev(db, inv_id, "email_security", risk_score=0.75)
        db.commit()

        first = generate_and_rank_hypotheses(db, inv_id, "ORG-TEST")
        first_ids = {h["title"]: h["hypothesis_id"] for h in first}
        assert all(h["score_type"] == "deterministic_heuristic_ranking" for h in first)

        _add_ev(db, inv_id, "file_security", risk_score=0.85)
        db.commit()

        second = generate_and_rank_hypotheses(db, inv_id, "ORG-TEST")
        second_ids = {h["title"]: h["hypothesis_id"] for h in second}
        assert first_ids == second_ids

        audits = (
            db.query(AuditEventRecord)
            .filter(AuditEventRecord.event_type == "hypothesis_updated")
            .all()
        )
        assert len(audits) >= 1


def test_task_optimizer_recommendation_and_approved_dispatch():
    with SessionLocal() as db:
        inv_id = "INV-OPT-01"
        _create_inv(db, inv_id, initial_type="email")
        _add_ev(
            db,
            inv_id,
            "email_security",
            risk_score=0.8,
            user_id="finance",
            indicators={"domains": ["paypa1-verify.xyz"], "attachment_hashes": ["a" * 64]},
        )
        db.add(
            CollectorHealthRecord(
                collector_id="COL-NET-01",
                organisation_id="ORG-TEST",
                name="network_socket",
                running=True,
                health_state="online",
                last_heartbeat=_now(),
                last_success=_now(),
            )
        )
        db.commit()

        user = User(
            id=1,
            email="analyst@eri.local",
            full_name="Test Analyst",
            password_hash="x",
            role="analyst",
            organisation_id="ORG-TEST",
            is_active=True,
        )

        unapproved = optimize_investigation_tasks(
            inv_id,
            OptimizeTasksRequest(execute=True, approved=False),
            db=db,
            current_user=user,
        )
        assert unapproved["execution_status"] == "approval_required"
        assert unapproved["executed_tasks"] == []

        executed = optimize_investigation_tasks(
            inv_id,
            OptimizeTasksRequest(execute=True, approved=True, max_tasks=2),
            db=db,
            current_user=user,
        )
        assert executed["execution_status"] == "executed"
        assert len(executed["executed_tasks"]) >= 1
        tasks = db.query(AgentTaskRecord).filter(AgentTaskRecord.investigation_id == inv_id).all()
        assert len(tasks) >= 1


def test_ground_truth_relationship_metrics():
    with SessionLocal() as db:
        s09 = replay_scenario(db, "S09", "ORG-TEST", fault_type="none")
        assert s09["metrics"]["relationship_precision"] is None
        assert s09["metrics"]["relationship_recall"] is None

        s01 = replay_scenario(db, "S01", "ORG-TEST", fault_type="none")
        assert s01["metrics"]["rel_tp"] >= 1
        assert s01["metrics"]["relationship_precision"] is not None
        assert s01["metrics"]["relationship_recall"] is not None
        assert s01["metrics"]["false_association_rate"] is not None


def test_multi_org_isolation():
    with SessionLocal() as db:
        _create_inv(db, "INV-ORG-A", org_id="ORG-A")
        _add_ev(db, "INV-ORG-A", "email_security", org_id="ORG-A")
        db.commit()

        with pytest.raises(HTTPException) as exc:
            _require_investigation(db, "INV-ORG-A", "ORG-B")
        assert exc.value.status_code == 404

        rels_b = validate_investigation_relationships(db, "INV-ORG-A", "ORG-B")
        assert rels_b == []
        conf_b = evaluate_evidence_reliability_and_conflicts(db, "INV-ORG-A", "ORG-B")
        assert conf_b["agent_participation"] == 0.0
