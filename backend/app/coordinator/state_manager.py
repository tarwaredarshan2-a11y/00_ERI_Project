"""Persistent Shared Investigation State Manager."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.agents.base import AgentContext
from app.models.db_models import (
    AgentMessageRecord,
    AgentTaskProposalRecord,
    AgentTaskRecord,
    AuditEventRecord,
    EvidenceRecord,
    InvestigationRecord,
    NetworkSessionRecord,
    SecurityEventRecord,
)
from app.schemas.soc import AgentMessage, AgentTask, AgentTaskProposal, InvestigationStatus, SecurityEvent


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _json_safe(obj: Any) -> Any:
    if isinstance(obj, bytes):
        return f"<bytes:{len(obj)}>"
    if isinstance(obj, dict):
        return {k: _json_safe(v) for k, v in obj.items() if k != "raw_eml" and k != "content"}
    if isinstance(obj, list):
        return [_json_safe(v) for v in obj]
    return obj


class InvestigationStateManager:
    """Manages persistent shared investigation state without duplicating evidence."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def create_investigation(
        self,
        organisation_id: str,
        title: str,
        event: SecurityEvent,
        orchestration_id: str | None = None,
    ) -> InvestigationRecord:
        inv_id = event.investigation_id or f"INV-{uuid.uuid4().hex[:8].upper()}"
        orch_id = orchestration_id or f"ORCH-{uuid.uuid4().hex[:6].upper()}"
        inv = InvestigationRecord(
            investigation_id=inv_id,
            organisation_id=organisation_id,
            orchestration_id=orch_id,
            title=title[:240],
            status=InvestigationStatus.NEW.value,
            analysis_verdict="completed",
            initial_event_type=event.event_type,
            initial_event_json=json.dumps(_json_safe(event.payload)),
            indicators_json=json.dumps([i.model_dump() for i in event.indicators]),
        )
        self.db.add(inv)
        self.record_security_event(event, inv_id)
        self.record_audit(
            organisation_id=organisation_id,
            investigation_id=inv_id,
            actor="InvestigationSupervisor",
            event_type="investigation_created",
            details=f"Investigation {inv_id} created from {event.event_type} event ({event.source_id}).",
        )
        self.db.flush()
        return inv

    def record_security_event(self, event: SecurityEvent, investigation_id: str) -> SecurityEventRecord:
        row = SecurityEventRecord(
            event_id=event.event_id,
            investigation_id=investigation_id,
            organisation_id=event.organisation_id,
            event_type=event.event_type,
            source_id=event.source_id,
            source_type=event.source_type,
            is_synthetic=event.is_synthetic,
            data_origin=event.data_origin,
            payload_json=json.dumps(_json_safe(event.payload)),
            indicators_json=json.dumps([i.model_dump() for i in event.indicators]),
            metadata_json=json.dumps(_json_safe(event.metadata)),
            event_time=event.timestamp,
        )
        self.db.add(row)
        self.db.flush()
        return row

    def get_investigation(self, investigation_id: str) -> InvestigationRecord | None:
        return (
            self.db.query(InvestigationRecord)
            .filter(InvestigationRecord.investigation_id == investigation_id)
            .first()
        )

    def update_status(self, investigation_id: str, status: str, verdict: str | None = None) -> None:
        inv = self.get_investigation(investigation_id)
        if not inv:
            return
        inv.status = status
        if verdict is not None:
            inv.analysis_verdict = verdict
        inv.updated_at = _utc_now()

    def add_indicators(self, investigation_id: str, new_indicators: list[dict[str, Any]]) -> None:
        inv = self.get_investigation(investigation_id)
        if not inv or not new_indicators:
            return
        existing = json.loads(inv.indicators_json or "[]")
        seen = {(i.get("indicator_type"), str(i.get("value", "")).lower()) for i in existing}
        for ind in new_indicators:
            key = (ind.get("indicator_type"), str(ind.get("value", "")).lower())
            if key not in seen and ind.get("value"):
                seen.add(key)
                existing.append(ind)
        inv.indicators_json = json.dumps(existing)
        inv.updated_at = _utc_now()

    def add_missing_telemetry(self, investigation_id: str, items: list[str]) -> None:
        inv = self.get_investigation(investigation_id)
        if not inv or not items:
            return
        existing = json.loads(inv.missing_telemetry_json or "[]")
        merged = list(dict.fromkeys([*existing, *items]))
        inv.missing_telemetry_json = json.dumps(merged)

    def save_proposal(self, proposal: AgentTaskProposal, organisation_id: str) -> AgentTaskProposalRecord:
        row = AgentTaskProposalRecord(
            proposal_id=proposal.proposal_id,
            investigation_id=proposal.investigation_id,
            organisation_id=organisation_id,
            from_agent=proposal.from_agent,
            target_agent=proposal.target_agent,
            indicator_type=proposal.indicator_type,
            indicator_value=proposal.indicator_value[:240],
            reason=proposal.reason,
            priority=proposal.priority,
            depth=proposal.depth,
            payload_json=json.dumps(_json_safe(proposal.payload)),
            validation_status=proposal.validation_status,
            validation_reason=proposal.validation_reason,
        )
        self.db.add(row)
        self.db.flush()
        return row

    def save_task(self, task: AgentTask, organisation_id: str) -> AgentTaskRecord:
        row = AgentTaskRecord(
            task_id=task.task_id,
            investigation_id=task.investigation_id,
            organisation_id=organisation_id,
            proposal_id=task.proposal_id,
            agent_name=task.agent_name,
            task_type=task.task_type,
            indicator_type=task.indicator_type,
            indicator_value=task.indicator_value[:240],
            priority=task.priority,
            depth=task.depth,
            status=task.status,
            payload_json=json.dumps(_json_safe(task.payload)),
            result_finding_id=task.result_finding_id,
            error_message=task.error_message,
            attempts=task.attempts,
            duration_ms=task.duration_ms,
        )
        self.db.add(row)
        self.db.flush()
        return row

    def record_message(self, msg: AgentMessage, organisation_id: str) -> AgentMessageRecord:
        row = AgentMessageRecord(
            message_id=msg.message_id,
            investigation_id=msg.investigation_id,
            organisation_id=organisation_id,
            from_agent=msg.from_agent,
            to_agent=msg.to_agent,
            message_type=msg.message_type,
            task_id=msg.task_id,
            content_json=json.dumps(_json_safe(msg.content)),
            timestamp=msg.timestamp,
        )
        self.db.add(row)
        self.db.flush()
        return row

    def record_audit(
        self,
        organisation_id: str,
        actor: str,
        event_type: str,
        details: str,
        investigation_id: str | None = None,
        incident_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditEventRecord:
        row = AuditEventRecord(
            audit_id=f"AUD-{uuid.uuid4().hex[:8].upper()}",
            organisation_id=organisation_id,
            investigation_id=investigation_id,
            incident_id=incident_id,
            actor=actor,
            event_type=event_type,
            details=details,
            metadata_json=json.dumps(_json_safe(metadata or {})),
        )
        self.db.add(row)
        self.db.flush()
        return row

    def build_agent_context(
        self,
        investigation_id: str,
        organisation_id: str,
        task_id: str,
        depth: int,
        allowed_indicator_types: list[str] | None = None,
        parent_task_id: str | None = None,
    ) -> AgentContext:
        inv = self.get_investigation(investigation_id)
        ev_rows = (
            self.db.query(EvidenceRecord)
            .filter(
                EvidenceRecord.investigation_id == investigation_id,
                EvidenceRecord.organisation_id == organisation_id,
            )
            .all()
        )
        shared_findings = [
            {
                "finding_id": e.finding_id,
                "evidence_id": e.evidence_id,
                "agent_name": e.agent_name,
                "severity": e.severity,
                "finding_type": e.finding_type,
                "entities": json.loads(e.entities_json or "{}"),
                "summary": e.summary,
            }
            for e in ev_rows
        ]
        input_evidence_ids = [e.evidence_id for e in ev_rows if e.evidence_id]
        all_indicators = json.loads(inv.indicators_json or "[]") if inv else []
        if allowed_indicator_types:
            allowed_set = set(allowed_indicator_types)
            shared_indicators = [
                ind for ind in all_indicators if ind.get("indicator_type") in allowed_set
            ]
        else:
            shared_indicators = all_indicators
        missing = json.loads(inv.missing_telemetry_json or "[]") if inv else []

        net_rows = (
            self.db.query(NetworkSessionRecord)
            .filter(NetworkSessionRecord.organisation_id == organisation_id)
            .order_by(NetworkSessionRecord.observed_at.desc())
            .limit(50)
            .all()
        )
        org_network_sessions = [
            {
                "session_id": s.session_id,
                "device": s.hostname,
                "src_ip": s.src_ip,
                "dst_ip": s.dst_ip,
                "dst_port": s.dst_port,
                "protocol": s.protocol,
                "domain": s.domain,
                "process": s.process_name,
            }
            for s in net_rows
        ]

        log_rows = (
            self.db.query(EvidenceRecord)
            .filter(
                EvidenceRecord.organisation_id == organisation_id,
                EvidenceRecord.agent_name == "log_analysis",
            )
            .order_by(EvidenceRecord.observed_at.desc())
            .limit(20)
            .all()
        )
        org_recent_endpoint_events = [
            {
                "finding_id": r.finding_id,
                "evidence_id": r.evidence_id,
                "severity": r.severity,
                "summary": r.summary,
                "entities": json.loads(r.entities_json or "{}"),
                "observed_at": r.observed_at.isoformat() if r.observed_at else "",
            }
            for r in log_rows
        ]

        return AgentContext(
            investigation_id=investigation_id,
            organisation_id=organisation_id,
            task_id=task_id,
            depth=depth,
            parent_task_id=parent_task_id,
            input_evidence_ids=input_evidence_ids,
            shared_findings=shared_findings,
            shared_indicators=shared_indicators,
            missing_telemetry=missing,
            org_network_sessions=org_network_sessions,
            org_recent_endpoint_events=org_recent_endpoint_events,
        )
