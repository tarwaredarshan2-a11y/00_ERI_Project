"""Multi-Agent Acceptance Tests verifying Collaborative Investigation Architecture (Criteria 1-10)."""
from __future__ import annotations

import os
import sys
import uuid
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("DATABASE_URL", "sqlite:///./test_core_eri.db")

from app.agents.base import AgentCapability, AgentContext, AgentExecutionResult, BaseAgent  # noqa: E402
from app.agents.registry import AgentCapabilityRegistry, AgentRegistry  # noqa: E402
from app.coordinator.orchestrator import orchestrate_email_investigation, orchestrate_event_investigation  # noqa: E402
from app.coordinator.supervisor import InvestigationSupervisor  # noqa: E402
from app.database.migrations import run_migrations  # noqa: E402
from app.database.seed import seed_database  # noqa: E402
from app.database.session import SessionLocal, engine  # noqa: E402
from app.models.db_models import AuditEventRecord, EvidenceRecord, IncidentRecord, InvestigationRecord  # noqa: E402
from app.schemas.soc import SecurityEvent  # noqa: E402


def test_security_event_requires_explicit_organisation_scope() -> None:
    with pytest.raises(ValidationError, match="organisation_id"):
        SecurityEvent(event_id="EVT-NO-ORG", event_type="email", payload={})


@pytest.fixture()
def db():
    run_migrations(engine)
    session = SessionLocal()
    seed_database(session, include_replay_data=True)
    try:
        yield session
    finally:
        session.close()


def test_usb_activity_in_log_agent_triggers_file_agent(db) -> None:
    """Criterion 1 & 2: USB activity detected by Log Agent triggers File Agent when file bytes are accessible."""
    res = orchestrate_event_investigation(
        db=db,
        organisation_id="ORG-001",
        event_type="endpoint_log",
        payload={
            "events": [
                {
                    "event_type": "usb_file_write",
                    "user": "alice@acme-sme.local",
                    "device": "WS-USB-09",
                    "usb_file_path": "E:\\payroll_tool.exe",
                    "file_content": b"MZ\x90\x00FAKE_PE_HEADER_FOR_TEST",
                }
            ]
        },
    )
    assert res["primary_finding"]["agent_name"] == "log_analysis"
    assert any(p["target_agent"] == "file_security" and p["validation_status"] == "approved" for p in res["proposals"])
    assert any(f["agent_name"] == "file_security" for f in res["followup_findings"])


def test_late_arriving_event_updates_investigation_and_reassesses(db) -> None:
    """Criterion 5: New late-arriving evidence attaches to an existing investigation and triggers reassessment."""
    msg = EmailMessage()
    msg["From"] = "ceo-spoof@late-reassess.xyz"
    msg["To"] = "cfo@acme-sme.local"
    msg["Subject"] = "URGENT wire transfer"
    msg["Authentication-Results"] = "spf=fail dkim=fail dmarc=fail"
    msg.set_content("Verify at https://late-reassess.xyz/pay")

    initial = orchestrate_email_investigation(db=db, organisation_id="ORG-001", raw_eml=msg.as_bytes())
    inv_id = initial["investigation_id"]
    inc_id = initial["incident_id"]
    assert inv_id is not None and inc_id is not None

    late_event = SecurityEvent(
        event_id=f"EVT-LATE-{uuid.uuid4().hex[:6].upper()}",
        investigation_id=inv_id,
        organisation_id="ORG-001",
        event_type="endpoint_log",
        source_id="SRC-LATE-ENDPOINT",
        payload={
            "events": [
                {
                    "user": "cfo@acme-sme.local",
                    "device": "WS-CFO-01",
                    "parent_process": "outlook.exe",
                    "process": "powershell.exe",
                    "command_line": "powershell -EncodedCommand SQBFAFgA",
                }
            ]
        },
    )
    reassessed = InvestigationSupervisor(db=db).run_investigation(late_event)
    assert reassessed["investigation_id"] == inv_id
    assert reassessed["incident_id"] == inc_id

    ev_rows = db.query(EvidenceRecord).filter(EvidenceRecord.investigation_id == inv_id).all()
    agents = {e.agent_name for e in ev_rows}
    assert {"email_security", "network_security", "log_analysis"}.issubset(agents)

    audits = db.query(AuditEventRecord).filter(AuditEventRecord.investigation_id == inv_id).all()
    assert any(a.event_type == "late_event_reassessment" for a in audits)


def test_invalid_agent_response_and_unavailable_agent_are_recorded_as_failures(db) -> None:
    """Failure handling: Invalid response or unavailable agent is never silently treated as no threat."""

    class BadReturnAgent(BaseAgent):
        capability = AgentCapability(
            agent_name="bad_return_agent",
            display_name="Bad Return",
            supported_event_types=["bad_return"],
            supported_indicator_types=["domain"],
        )

        def execute(self, payload: dict[str, Any], context: AgentContext) -> Any:
            return {"not": "an AgentExecutionResult"}  # type: ignore[return-value]

    reg = AgentRegistry()
    reg.register(BadReturnAgent())
    sup = InvestigationSupervisor(db=db, registry=reg, capability_registry=AgentCapabilityRegistry(reg), max_retries=0)
    res_bad = sup.run_investigation(
        SecurityEvent(
            event_id=f"EVT-BAD-{uuid.uuid4().hex[:6]}",
            organisation_id="ORG-001",
            event_type="bad_return",
            payload={},
        )
    )
    assert res_bad["tasks"][0]["status"] == "failed"
    assert "Invalid response" in (res_bad["tasks"][0]["error_message"] or "")

    # Unavailable agent (not in registry)
    empty_reg = AgentRegistry()
    sup_empty = InvestigationSupervisor(
        db=db, registry=empty_reg, capability_registry=AgentCapabilityRegistry(empty_reg), max_retries=0
    )
    res_unavail = sup_empty.run_investigation(
        SecurityEvent(
            event_id=f"EVT-UNAVAIL-{uuid.uuid4().hex[:6]}",
            organisation_id="ORG-001",
            event_type="email",
            payload={},
        )
    )
    assert res_unavail["tasks"][0]["status"] == "failed"
    assert "not found in registry" in (res_unavail["tasks"][0]["error_message"] or "")
