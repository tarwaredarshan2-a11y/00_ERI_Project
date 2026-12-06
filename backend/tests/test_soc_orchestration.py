"""Comprehensive Mini-SOC Multi-Agent Orchestration, Safeguards, Approval, and E2E Tests."""
from __future__ import annotations

import json
import os
import sys
import time
import uuid
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("DATABASE_URL", "sqlite:///./test_core_eri.db")

from app.agents.base import AgentCapability, AgentContext, AgentExecutionResult, BaseAgent  # noqa: E402
from app.agents.registry import AgentCapabilityRegistry, AgentRegistry, build_default_registry  # noqa: E402
from app.agents.network_agent.analyzer import analyze_network_events  # noqa: E402
from app.coordinator.completion_engine import CompletionEngine  # noqa: E402
from app.coordinator.correlation import detect_duplicate_and_conflicting_evidence, persist_finding_and_correlate  # noqa: E402
from app.coordinator.orchestrator import orchestrate_email_investigation, orchestrate_event_investigation  # noqa: E402
from app.coordinator.report_builder import build_incident_report  # noqa: E402
from app.coordinator.response_engine import (  # noqa: E402
    approve_or_reject_action,
    ensure_response_actions_for_incident,
    execute_response_action,
    verify_response_action,
)
from app.coordinator.risk import calculate_incident_risk  # noqa: E402
from app.coordinator.supervisor import InvestigationSupervisor  # noqa: E402
from app.coordinator.task_validator import TaskValidator  # noqa: E402
from app.database.migrations import run_migrations  # noqa: E402
from app.database.seed import seed_database  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.database.session import SessionLocal, engine  # noqa: E402
from app.models.db_models import AgentTaskRecord, EvidenceRecord, IncidentRecord, InvestigationRecord, User  # noqa: E402
from app.schemas.finding import FindingSchema  # noqa: E402
from app.schemas.soc import AgentTaskProposal, AnalysisStatus, InvestigationStatus, SecurityEvent  # noqa: E402


@pytest.fixture()
def db():
    run_migrations(engine)
    session = SessionLocal()
    seed_database(session, include_replay_data=True)
    for email, name, role in (
        ("admin@eri-sec.local", "Test Admin", "admin"),
        ("analyst@eri-sec.local", "Test Analyst", "analyst"),
    ):
        if not session.query(User).filter(User.email == email).first():
            session.add(
                User(
                    email=email,
                    full_name=name,
                    password_hash=hash_password("test-user-password"),
                    role=role,
                    organisation_id="ORG-001",
                    is_active=True,
                )
            )
    session.commit()
    try:
        yield session
    finally:
        session.close()


def test_1_2_3_email_proposes_file_and_network_and_correlates(db) -> None:
    """Scenarios 1, 2, 3, 5, 14: Email triggers Email Agent -> proposes File & Network -> correlated with provenance."""
    msg = EmailMessage()
    msg["From"] = "attacker@evil-soc-test.xyz"
    msg["To"] = "alice@acme-sme.local"
    msg["Subject"] = "URGENT wire transfer invoice"
    msg["Authentication-Results"] = "spf=fail dkim=fail dmarc=fail"
    msg.set_content("Verify now at https://evil-soc-test.xyz/login")
    msg.add_attachment(
        b"%PDF-1.4\n/OpenAction /JavaScript\nhttps://c2-drop.xyz/stage2",
        maintype="application",
        subtype="pdf",
        filename="invoice.pdf",
    )

    res = orchestrate_email_investigation(db=db, organisation_id="ORG-001", raw_eml=msg.as_bytes())
    assert res["primary_finding"]["agent_name"] == "email_security"
    targets = {p["target_agent"] for p in res["proposals"] if p["validation_status"] == "approved"}
    assert "file_security" in targets
    assert "network_security" in targets
    assert res["incident_id"] is not None

    ev_rows = db.query(EvidenceRecord).filter(EvidenceRecord.investigation_id == res["investigation_id"]).all()
    assert len({e.agent_name for e in ev_rows}) >= 3
    assert all(e.evidence_id and e.source_id and e.method for e in ev_rows)

    network_tasks = (
        db.query(AgentTaskRecord)
        .filter(
            AgentTaskRecord.investigation_id == res["investigation_id"],
            AgentTaskRecord.agent_name == "network_security",
        )
        .all()
    )
    assert network_tasks
    assert all(json.loads(task.payload_json)["events"] == [] for task in network_tasks)
    investigation = (
        db.query(InvestigationRecord)
        .filter(InvestigationRecord.investigation_id == res["investigation_id"])
        .one()
    )
    assert "Related telemetry not observed or not available." in json.loads(
        investigation.missing_telemetry_json
    )


def test_network_analysis_reports_unconfigured_ip_reputation() -> None:
    result = analyze_network_events(
        events=[{"dst_ip": "185.220.101.7", "dst_port": 443}],
        organisation_id="ORG-001",
    )

    assert not any("185.220.101.7" in anomaly for anomaly in result["anomalies"])
    assert any("IP reputation was not assessed" in item for item in result["finding"].limitations)


def test_endpoint_domain_without_network_event_is_not_promoted_to_a_flow(db) -> None:
    res = orchestrate_event_investigation(
        db=db,
        organisation_id="ORG-001",
        event_type="endpoint_log",
        payload={
            "events": [
                {
                    "event_type": "process_start",
                    "user": "analyst@example.invalid",
                    "device": "WS-TEST-01",
                    "parent_process": "winword.exe",
                    "process": "powershell.exe",
                    "command_line": "powershell -EncodedCommand SQBFAFgA",
                    "domain": "c2-log-test.xyz",
                }
            ]
        },
    )

    task = (
        db.query(AgentTaskRecord)
        .filter(
            AgentTaskRecord.investigation_id == res["investigation_id"],
            AgentTaskRecord.agent_name == "network_security",
        )
        .one()
    )
    payload = json.loads(task.payload_json)
    assert payload["events"] == []
    assert payload["domain"] == "c2-log-test.xyz"
    investigation = (
        db.query(InvestigationRecord)
        .filter(InvestigationRecord.investigation_id == res["investigation_id"])
        .one()
    )
    assert "Related telemetry not observed or not available." in json.loads(
        investigation.missing_telemetry_json
    )


def test_4_network_triggers_endpoint_investigation(db) -> None:
    """Scenario 4: Network findings dynamically propose and trigger Endpoint Log investigation."""
    res = orchestrate_event_investigation(
        db=db,
        organisation_id="ORG-001",
        event_type="network",
        payload={
            "events": [
                {
                    "src_ip": "10.20.4.22",
                    "dst_ip": "185.220.101.7",
                    "dst_port": 4444,
                    "domain": "beacon-c2.xyz",
                    "device": "WS-FIN-22",
                    "user": "bob@acme-sme.local",
                }
            ],
            "endpoint_events": [
                {
                    "user": "bob@acme-sme.local",
                    "device": "WS-FIN-22",
                    "parent_process": "winword.exe",
                    "process": "powershell.exe",
                    "command_line": "powershell -EncodedCommand SQBFAFgA",
                }
            ],
        },
    )
    assert res["primary_finding"]["agent_name"] == "network_security"
    assert any(p["target_agent"] == "log_analysis" and p["validation_status"] == "approved" for p in res["proposals"])
    assert any(f["agent_name"] == "log_analysis" for f in res["followup_findings"])


def test_6_and_15_duplicate_tasks_and_cycle_and_limits() -> None:
    """Scenarios 6 & 15: Duplicate tasks, delegation cycles, and max limits are rejected cleanly."""
    cap_reg = AgentCapabilityRegistry(build_default_registry())
    validator = TaskValidator(capability_registry=cap_reg, max_tasks=4, max_depth=2, max_followup_per_type=2)
    p1 = AgentTaskProposal(
        proposal_id="P1",
        investigation_id="INV-1",
        from_agent="email_security",
        target_agent="network_security",
        indicator_type="domain",
        indicator_value="bad.xyz",
        reason="test",
        depth=1,
    )
    assert validator.validate(p1).approved is True
    # Duplicate
    assert validator.validate(p1).status == "deduplicated"
    # Cycle back from network_security -> email_security on same indicator
    p_cycle = AgentTaskProposal(
        proposal_id="P2",
        investigation_id="INV-1",
        from_agent="network_security",
        target_agent="email_security",
        indicator_type="domain",
        indicator_value="bad.xyz",
        reason="cycle",
        depth=2,
    )
    assert validator.validate(p_cycle).status == "rejected_cycle"
    # Depth limit
    p_depth = AgentTaskProposal(
        proposal_id="P3",
        investigation_id="INV-1",
        from_agent="email_security",
        target_agent="network_security",
        indicator_type="domain",
        indicator_value="other.xyz",
        reason="deep",
        depth=3,
    )
    assert validator.validate(p_depth).status == "skipped_limit"


def test_7_and_8_agent_timeout_and_failure_recorded(db) -> None:
    """Scenarios 7 & 8: Agent timeout and crash are recorded visibly as failed/timeout tasks."""

    class SlowAgent(BaseAgent):
        capability = AgentCapability(
            agent_name="slow_agent",
            display_name="Slow",
            supported_event_types=["slow"],
            supported_indicator_types=["domain"],
            max_timeout_seconds=0.1,
        )

        def execute(self, payload: dict[str, Any], context: AgentContext) -> AgentExecutionResult:
            time.sleep(0.4)
            raise RuntimeError("Should have timed out")

    class CrashAgent(BaseAgent):
        capability = AgentCapability(
            agent_name="crash_agent",
            display_name="Crash",
            supported_event_types=["crash"],
            supported_indicator_types=["domain"],
        )

        def execute(self, payload: dict[str, Any], context: AgentContext) -> AgentExecutionResult:
            raise ValueError("Simulated analyzer crash")

    reg = AgentRegistry()
    reg.register(SlowAgent())
    reg.register(CrashAgent())
    cap = AgentCapabilityRegistry(reg)

    sup_slow = InvestigationSupervisor(db=db, registry=reg, capability_registry=cap, agent_timeout_seconds=0.1, max_retries=0)
    res_slow = sup_slow.run_investigation(
        SecurityEvent(
            event_id=f"EVT-SLOW-{int(time.time()*1000)}",
            organisation_id="ORG-001",
            event_type="slow",
            payload={},
        )
    )
    assert res_slow["tasks"][0]["status"] == "timeout"

    sup_crash = InvestigationSupervisor(db=db, registry=reg, capability_registry=cap, max_retries=0)
    res_crash = sup_crash.run_investigation(
        SecurityEvent(
            event_id=f"EVT-CRASH-{int(time.time()*1000)}",
            organisation_id="ORG-001",
            event_type="crash",
            payload={},
        )
    )
    assert res_crash["tasks"][0]["status"] == "failed"


def test_9_missing_telemetry_returns_insufficient_data(db) -> None:
    """Scenario 9: Empty/missing telemetry returns INSUFFICIENT_DATA instead of declaring safe."""
    res = orchestrate_event_investigation(
        db=db,
        organisation_id="ORG-001",
        event_type="endpoint_log",
        payload={"events": []},
    )
    assert res["primary_finding"]["analysis_status"] == AnalysisStatus.INSUFFICIENT_DATA.value
    assert res["completion"]["verdict"] == AnalysisStatus.INSUFFICIENT_DATA.value
    assert res["completion"]["status"] == InvestigationStatus.AWAITING_DATA.value


def test_10_conflicting_findings_remain_visible(db) -> None:
    """Scenario 10: Conflicting severity findings on the same entity are detected and preserved."""
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    uid = f"{int(time.time()*1000)}"
    f_high = FindingSchema(
        finding_id=f"F-CH-{uid[-6:]}",
        evidence_id=f"EVID-CH-{uid[-6:]}",
        agent_name="network_security",
        organisation_id="ORG-001",
        finding_type="network_c2_anomaly",
        severity="high",
        confidence="high",
        confidence_method="rules",
        event_time=now,
        observed_at=now,
        title="High risk domain",
        summary="Malicious C2",
        entities={"domain": f"conflict-{uid}.xyz"},
        method="test",
    )
    f_low = FindingSchema(
        finding_id=f"F-CL-{uid[-6:]}",
        evidence_id=f"EVID-CL-{uid[-6:]}",
        agent_name="email_security",
        organisation_id="ORG-001",
        finding_type="email_inspected",
        severity="informational",
        confidence="medium",
        confidence_method="rules",
        event_time=now,
        observed_at=now,
        title="Benign email",
        summary="No phishing text",
        entities={"domain": f"conflict-{uid}.xyz"},
        method="test",
    )
    ev1 = persist_finding_and_correlate(db, f_high)
    f_low.incident_id = ev1.incident_id
    ev2 = persist_finding_and_correlate(db, f_low)
    analysis = detect_duplicate_and_conflicting_evidence([ev1, ev2])
    assert len(analysis["conflicts"]) == 1
    assert analysis["conflicts"][0]["entity_value"] == f"conflict-{uid}.xyz"


def test_11_investigation_does_not_close_with_pending_critical_tasks(db) -> None:
    """Scenario 11: Investigation cannot close while pending critical tasks exist."""
    res = orchestrate_event_investigation(
        db=db,
        organisation_id="ORG-001",
        event_type="network",
        payload={"events": [{"src_ip": "10.0.0.5", "dst_ip": "185.220.101.7", "dst_port": 4444}]},
    )
    inv_id = res["investigation_id"]
    db.add(
        AgentTaskRecord(
            task_id=f"TASK-PEND-{int(time.time()*1000) % 100000}",
            investigation_id=inv_id,
            organisation_id="ORG-001",
            agent_name="log_analysis",
            task_type="followup_device",
            priority="critical",
            status="pending",
        )
    )
    db.commit()
    comp = CompletionEngine().evaluate(db, inv_id)
    assert comp["checks"]["can_close"] is False
    assert comp["status"] == InvestigationStatus.INVESTIGATING.value


def test_12_and_13_approval_and_dry_run_cannot_claim_containment(db) -> None:
    """High-impact actions require approval; a dry run cannot be recorded as real containment."""
    analyst = db.query(User).filter(User.email == "analyst@eri-sec.local").first()
    admin = db.query(User).filter(User.email == "admin@eri-sec.local").first()
    unique = uuid.uuid4().hex[:8]
    res = orchestrate_event_investigation(
        db=db,
        organisation_id="ORG-001",
        event_type="network",
        payload={
            "events": [
                {
                    "src_ip": f"10.250.{int(unique[:2], 16) % 254 + 1}.{int(unique[2:4], 16) % 254 + 1}",
                    "dst_ip": f"198.51.100.{int(unique[4:6], 16) % 254 + 1}",
                    "dst_port": 4444,
                    "device": f"WS-REOPEN-{unique}",
                }
            ]
        },
    )
    inc = db.query(IncidentRecord).filter(IncidentRecord.incident_id == res["incident_id"]).first()

    actions = ensure_response_actions_for_incident(db, inc)
    high_act = next(a for a in actions if a.required_role == "admin")

    # Cannot execute before approval
    with pytest.raises(PermissionError):
        execute_response_action(db, high_act.action_id, admin, dry_run=True)

    # Analyst cannot approve admin-required action
    with pytest.raises(PermissionError):
        approve_or_reject_action(db, high_act.action_id, analyst, "approve")

    # Admin approves and executes dry-run
    approve_or_reject_action(db, high_act.action_id, admin, "approve", "Approved for containment")
    exec_act = execute_response_action(db, high_act.action_id, admin, dry_run=True)
    assert exec_act.execution_status == "dry_run_completed"

    with pytest.raises(PermissionError, match="no live response adapter"):
        verify_response_action(db, high_act.action_id, admin, containment_confirmed=False, details="C2 beacon still active")
    db.refresh(inc)
    assert inc.status != "resolved"


def test_end_to_end_phishing_to_execution_to_c2_to_report(db) -> None:
    """Full E2E: Phishing email + attachment + domain + endpoint execution + C2 -> risk -> approval -> verification -> 13-section report."""
    admin = db.query(User).filter(User.email == "admin@eri-sec.local").first()
    msg = EmailMessage()
    msg["From"] = "payroll@evil-e2e-phish.xyz"
    msg["To"] = "alice@acme-sme.local"
    msg["Subject"] = "URGENT: Verify payroll password"
    msg["Authentication-Results"] = "spf=fail dkim=fail dmarc=fail"
    msg.set_content("Click https://evil-e2e-phish.xyz/login immediately.")
    msg.add_attachment(
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        maintype="application",
        subtype="octet-stream",
        filename="payroll_update.exe",
    )

    orch = orchestrate_email_investigation(db=db, organisation_id="ORG-001", raw_eml=msg.as_bytes())
    inc_id = orch["incident_id"]
    assert inc_id is not None

    # Correlate endpoint execution + C2 network callback into the same incident
    net_res = orchestrate_event_investigation(
        db=db,
        organisation_id="ORG-001",
        event_type="network",
        payload={
            "events": [
                {
                    "src_ip": "10.20.4.15",
                    "dst_ip": "198.51.100.250",
                    "dst_port": 4444,
                    "domain": "evil-e2e-phish.xyz",
                    "device": "WS-ALICE-01",
                    "user": "alice@acme-sme.local",
                }
            ],
            "endpoint_events": [
                {
                    "user": "alice@acme-sme.local",
                    "device": "WS-ALICE-01",
                    "parent_process": "outlook.exe",
                    "process": "powershell.exe",
                    "command_line": "powershell -EncodedCommand SQBFAFgA",
                }
            ],
        },
    )
    assert net_res["incident_id"] == inc_id

    inc = db.query(IncidentRecord).filter(IncidentRecord.incident_id == inc_id).first()
    actions = ensure_response_actions_for_incident(db, inc)
    act = actions[0]
    approve_or_reject_action(db, act.action_id, admin, "approve")
    execute_response_action(db, act.action_id, admin, dry_run=True)
    with pytest.raises(PermissionError, match="no live response adapter"):
        verify_response_action(db, act.action_id, admin, containment_confirmed=True, details="Host isolated and domain blocked")

    report = build_incident_report(db, inc_id, "ORG-001")
    assert set(report["4_agents_involved"]) >= {"email_security", "file_security", "network_security", "log_analysis"}
    assert report["8_risk_assessment"]["risk_score"] >= 65.0
    assert "13_final_incident_status" in report
    assert "## 1. Executive Summary" in report["markdown"]


def test_benign_email_does_not_false_positive(db) -> None:
    """Benign email should remain informational and not trigger downstream network cascade."""
    res = orchestrate_email_investigation(
        db=db,
        organisation_id="ORG-001",
        sender="colleague@acme-sme.local",
        recipient="alice@acme-sme.local",
        subject="Weekly team standup notes",
        body="Hi Alice, here are the notes from today's meeting. Have a great week!",
        auth_results_header="spf=pass dkim=pass dmarc=pass",
    )
    assert res["primary_finding"]["severity"] == "informational"
    assert len(res["followup_findings"]) == 0
