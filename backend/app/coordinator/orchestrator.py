"""Orchestrator facade delegating to the dynamic InvestigationSupervisor while preserving backward compatibility."""
from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.coordinator.supervisor import InvestigationSupervisor
from app.schemas.soc import SecurityEvent, SecurityIndicator

MAX_FOLLOWUP_INDICATORS = 3
MAX_ORCHESTRATION_SECONDS = 5.0


def orchestrate_event_investigation(
    db: Session,
    organisation_id: str,
    event_type: str,
    payload: dict[str, Any],
    source_id: str = "SRC-ORCHESTRATOR",
    source_type: str = "api_submission",
    title: str | None = None,
    indicators: list[SecurityIndicator] | None = None,
    is_synthetic: bool = False,
    data_origin: str = "MANUAL",
) -> dict[str, Any]:
    """Run a dynamic, capability-gated multi-agent investigation from any initial security event."""
    event = SecurityEvent(
        event_id=f"EVT-{uuid.uuid4().hex[:8].upper()}",
        organisation_id=organisation_id,
        event_type=event_type,
        source_id=source_id,
        source_type=source_type,
        is_synthetic=is_synthetic,
        data_origin="SIMULATED" if is_synthetic else data_origin,
        payload=payload,
        indicators=indicators or [],
    )
    supervisor = InvestigationSupervisor(db=db)
    return supervisor.run_investigation(event=event, title=title)


def orchestrate_email_investigation(
    db: Session,
    organisation_id: str,
    sender: str | None = None,
    recipient: str | None = None,
    subject: str | None = None,
    body: str | None = None,
    auth_results_header: str | None = None,
    raw_eml: bytes | None = None,
    source_id: str = "SRC-EMAIL-ORCH",
    source_type: str = "email_submission",
    data_origin: str = "MANUAL",
    is_synthetic: bool = False,
) -> dict[str, Any]:
    """Run dynamic multi-agent investigation starting from an email or .eml payload."""
    payload: dict[str, Any] = {
        "sender": sender,
        "recipient": recipient,
        "subject": subject,
        "body": body,
        "auth_results_header": auth_results_header,
        "raw_eml": raw_eml,
    }
    indicators: list[SecurityIndicator] = []
    if sender:
        indicators.append(SecurityIndicator(indicator_type="email", value=sender))
    if recipient:
        indicators.append(SecurityIndicator(indicator_type="user", value=recipient))

    return orchestrate_event_investigation(
        db=db,
        organisation_id=organisation_id,
        event_type="email",
        payload=payload,
        source_id=source_id,
        source_type=source_type,
        title=f"Email investigation: {subject or sender or 'raw .eml'}",
        indicators=indicators,
        data_origin=data_origin,
        is_synthetic=is_synthetic,
    )
