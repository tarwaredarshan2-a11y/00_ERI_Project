from __future__ import annotations

import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi import HTTPException

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("DATABASE_URL", f"sqlite:///{BACKEND_DIR / 'test_eri_x.db'}")

from app.api.routes.investigations import (  # noqa: E402
    OptimizeTasksRequest,
    _require_investigation,
    get_investigation_evidence_gaps,
    get_investigation_hypotheses,
    get_investigation_relationships,
    optimize_investigation_tasks,
)
from app.coordinator.confidence_engine import evaluate_evidence_reliability_and_conflicts  # noqa: E402
from app.coordinator.gap_detector import detect_evidence_gaps  # noqa: E402
from app.coordinator.hypothesis_engine import generate_and_rank_hypotheses  # noqa: E402
from app.coordinator.relationship_validator import validate_investigation_relationships  # noqa: E402
from app.coordinator.scenario_engine import SCENARIOS, replay_scenario  # noqa: E402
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
    source_id: str | None = None,
    method: str = "deterministic",
    analysis_status: str = "completed",
    raw_excerpt: str = '{"sample": true}',
    event_time: datetime | None = None,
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

    ts = event_time or _now()
    db.add(
        EvidenceRecord(
            evidence_id=ev_id,
            finding_id=f"FND-{ev_id}",
            organisation_id=org_id,
            investigation_id=inv_id,
            source_id=f"SRC-{agent_name}" if source_id is None else source_id,
            agent_name=agent_name,
            finding_type=agent_name,
            data_origin="TEST",
            title=summary,
            summary=summary,
            severity="high" if risk_score >= 0.6 else "low",
            confidence="high" if risk_score >= 0.6 else "medium",
            entities_json=json.dumps(entities),
            raw_excerpt=raw_excerpt,
            method=method,
            hash_ref=file_hash,
            analysis_status=analysis_status,
            event_time=ts,
            observed_at=ts,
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


def test_missing_provenance_downgrades_relationships_and_flags_conflict():
    with SessionLocal() as db:
        inv_id = "INV-PROV-01"
        _create_inv(db, inv_id, initial_type="file")
        sha = "f" * 64
        _add_ev(db, inv_id, "email_security", file_hash=sha, source_id="", method="")
        _add_ev(db, inv_id, "file_security", file_hash=sha, source_id="SRC-FILE", method="yara")
        db.commit()

        rels = validate_investigation_relationships(db, inv_id, "ORG-TEST")
        assert not any(r["validation_status"] == "VALIDATED" for r in rels)
        assert any(r["relationship_type"] == "HASH_MATCH" and r["validation_status"] == "WEAK" for r in rels)

        conf = evaluate_evidence_reliability_and_conflicts(db, inv_id, "ORG-TEST")
        assert any(c["conflict_type"] == "missing_provenance" for c in conf["conflicts"])


def test_independent_vs_dependent_corroboration_for_confirmed():
    with SessionLocal() as db:
        inv_id = "INV-IND-01"
        _create_inv(db, inv_id, initial_type="email")
        # Both findings share the exact same source_id -> NOT independent corroboration
        _add_ev(
            db,
            inv_id,
            "email_security",
            source_id="SRC-SHARED",
            indicators={"domain": "c2.xyz"},
            risk_score=0.9,
        )
        _add_ev(
            db,
            inv_id,
            "network_security",
            source_id="SRC-SHARED",
            indicators={"domain": "c2.xyz"},
            risk_score=0.9,
        )
        db.commit()

        validate_investigation_relationships(db, inv_id, "ORG-TEST")
        conf = evaluate_evidence_reliability_and_conflicts(db, inv_id, "ORG-TEST")
        assert conf["is_calibrated_probability"] is False
        assert not any(a["evidence_state"] == "CONFIRMED" for a in conf["evidence_assessments"])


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


def test_insufficient_evidence_never_forces_leading_hypothesis():
    with SessionLocal() as db:
        inv_id = "INV-INSUFF-01"
        _create_inv(db, inv_id, initial_type="network")
        # Only an INSUFFICIENT_DATA finding exists -> must not force leading attack/benign hypothesis
        _add_ev(
            db,
            inv_id,
            "network_security",
            risk_score=0.2,
            analysis_status="INSUFFICIENT_DATA",
            summary="No network flow telemetry observed",
        )
        db.commit()

        detect_evidence_gaps(db, inv_id, "ORG-TEST")
        hyps = generate_and_rank_hypotheses(db, inv_id, "ORG-TEST")
        assert not any(h["status"] == "leading" for h in hyps)
        assert any(h["status"] in {"insufficient_evidence", "undetermined"} for h in hyps)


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


def test_task_optimizer_blocks_missing_and_placeholder_indicators():
    with SessionLocal() as db:
        inv_id = "INV-PLACEHOLDER-01"
        _create_inv(db, inv_id, initial_type="email")
        _add_ev(
            db,
            inv_id,
            "email_security",
            risk_score=0.8,
            user_id="unknown",
            indicators={"domain": "unresolved-external.invalid", "device": "local-host"},
        )
        db.add(
            CollectorHealthRecord(
                collector_id="COL-NET-P",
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
        res = optimize_investigation_tasks(
            inv_id,
            OptimizeTasksRequest(execute=True, approved=True),
            db=db,
            current_user=user,
        )
        assert any(t["status"] == "blocked_missing_indicator" for t in res["executed_tasks"])
        assert db.query(AgentTaskRecord).filter(AgentTaskRecord.investigation_id == inv_id).count() == 0


def test_approval_authorization_and_audit_history():
    with SessionLocal() as db:
        inv_id = "INV-AUTH-01"
        _create_inv(db, inv_id, initial_type="email")
        _add_ev(db, inv_id, "email_security", risk_score=0.8, indicators={"domains": ["paypa1-verify.xyz"]})
        db.commit()

        viewer = User(
            id=2,
            email="viewer@eri.local",
            full_name="Read Only Viewer",
            password_hash="x",
            role="viewer",
            organisation_id="ORG-TEST",
            is_active=True,
        )
        with pytest.raises(HTTPException) as exc:
            optimize_investigation_tasks(
                inv_id,
                OptimizeTasksRequest(execute=True, approved=True),
                db=db,
                current_user=viewer,
            )
        assert exc.value.status_code == 403


def test_duplicate_dispatch_and_idempotency():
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
            OptimizeTasksRequest(execute=True, approved=True, max_tasks=2, idempotency_key="idem-001"),
            db=db,
            current_user=user,
        )
        assert executed["execution_status"] == "executed"
        first_count = db.query(AgentTaskRecord).filter(AgentTaskRecord.investigation_id == inv_id).count()
        assert first_count >= 1

        # Idempotent replay with same key must not create duplicate tasks
        replay = optimize_investigation_tasks(
            inv_id,
            OptimizeTasksRequest(execute=True, approved=True, max_tasks=2, idempotency_key="idem-001"),
            db=db,
            current_user=user,
        )
        assert replay["execution_status"] == "idempotent_replay"
        assert db.query(AgentTaskRecord).filter(AgentTaskRecord.investigation_id == inv_id).count() == first_count


def test_partial_dispatch_failure_handled_safely():
    with SessionLocal() as db:
        inv_id = "INV-FAIL-01"
        _create_inv(db, inv_id, initial_type="email")
        _add_ev(
            db,
            inv_id,
            "email_security",
            risk_score=0.8,
            user_id="finance",
            indicators={"domains": ["paypa1-verify.xyz"]},
        )
        db.add(
            CollectorHealthRecord(
                collector_id="COL-NET-F",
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
        with patch("app.api.routes.investigations.TaskDispatcher.dispatch", side_effect=RuntimeError("simulated agent crash")):
            res = optimize_investigation_tasks(
                inv_id,
                OptimizeTasksRequest(execute=True, approved=True, max_tasks=1),
                db=db,
                current_user=user,
            )
        assert res["execution_status"] == "executed"
        assert any(t["status"] == "failed" and "simulated agent crash" in (t.get("error_message") or "") for t in res["executed_tasks"])


def test_late_arriving_evidence_invalidates_stale_api_responses():
    with SessionLocal() as db:
        inv_id = "INV-STALE-01"
        _create_inv(db, inv_id, initial_type="email")
        t0 = _now() - timedelta(minutes=10)
        _add_ev(db, inv_id, "email_security", risk_score=0.8, event_time=t0, indicators={"domain": "late-c2.xyz"})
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

        # Initial API calls populate cache
        rels_1 = get_investigation_relationships(inv_id, db=db, current_user=user)
        gaps_1 = get_investigation_evidence_gaps(inv_id, db=db, current_user=user)
        hyps_1 = get_investigation_hypotheses(inv_id, db=db, current_user=user)
        assert rels_1 == []
        assert any(g["responsible_agent"] == "network_security" and g["resolution_status"] == "open" for g in gaps_1)

        # Late-arriving network evidence arrives 5 minutes in the future relative to cached derived rows
        _add_ev(
            db,
            inv_id,
            "network_security",
            risk_score=0.85,
            event_time=_now() + timedelta(minutes=5),
            indicators={"domain": "late-c2.xyz"},
        )
        db.commit()

        rels_2 = get_investigation_relationships(inv_id, db=db, current_user=user)
        gaps_2 = get_investigation_evidence_gaps(inv_id, db=db, current_user=user)
        hyps_2 = get_investigation_hypotheses(inv_id, db=db, current_user=user)
        assert any(r["relationship_type"] == "CONNECTED_TO" and r["validation_status"] == "VALIDATED" for r in rels_2)
        assert any(g["responsible_agent"] == "network_security" and g["resolution_status"] == "resolved" for g in gaps_2)
        assert len(hyps_2) == len(hyps_1)


def test_exact_pair_ground_truth_prevents_duplicate_tp():
    assert len(SCENARIOS) >= 15
    with SessionLocal() as db:
        s09 = replay_scenario(db, "S09", "ORG-TEST", fault_type="none")
        assert s09["metrics"]["relationship_precision"] is None
        assert s09["metrics"]["relationship_recall"] is None

        # Duplicate events fault on S01 must NOT inflate rel_tp above unique expected pairs
        s01_clean = replay_scenario(db, "S01", "ORG-TEST", fault_type="none")
        s01_dup = replay_scenario(db, "S01", "ORG-TEST", fault_type="duplicate_events")
        assert s01_clean["metrics"]["rel_tp"] <= len(SCENARIOS["S01"]["expected_pair_relationships"])
        assert s01_dup["metrics"]["rel_tp"] <= len(SCENARIOS["S01"]["expected_pair_relationships"])
        assert s01_dup["metrics"]["rel_fp"] >= s01_clean["metrics"]["rel_fp"]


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
