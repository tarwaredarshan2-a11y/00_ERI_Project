"""Investigation Completion Engine — explicit readiness & lifecycle evaluation."""
from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from app.models.db_models import (
    AgentTaskRecord,
    EvidenceRecord,
    IncidentRecord,
    InvestigationRecord,
    ResponseActionRecord,
)
from app.schemas.soc import AnalysisStatus, InvestigationStatus


class CompletionEngine:
    """Evaluates whether an investigation is complete, awaiting data/approval, or reopened."""

    def evaluate(self, db: Session, investigation_id: str) -> dict[str, Any]:
        inv = (
            db.query(InvestigationRecord)
            .filter(InvestigationRecord.investigation_id == investigation_id)
            .first()
        )
        if not inv:
            return {"status": InvestigationStatus.NEW.value, "verdict": AnalysisStatus.UNKNOWN.value}

        tasks = (
            db.query(AgentTaskRecord)
            .filter(AgentTaskRecord.investigation_id == investigation_id)
            .all()
        )
        evidence = (
            db.query(EvidenceRecord)
            .filter(EvidenceRecord.investigation_id == investigation_id)
            .all()
        )
        pending_tasks = [t for t in tasks if t.status in ("pending", "running")]
        pending_critical = [t for t in pending_tasks if t.priority in ("high", "critical")]
        failed_tasks = [t for t in tasks if t.status in ("failed", "timeout")]
        completed_tasks = [t for t in tasks if t.status == "completed"]

        missing_telemetry = json.loads(inv.missing_telemetry_json or "[]")
        conflicting_findings = json.loads(inv.conflicting_findings_json or "[]")
        insufficient_ev = [
            e for e in evidence if e.analysis_status in (AnalysisStatus.INSUFFICIENT_DATA.value, AnalysisStatus.UNKNOWN.value)
        ]

        actions: list[ResponseActionRecord] = []
        if inv.incident_id:
            actions = (
                db.query(ResponseActionRecord)
                .filter(ResponseActionRecord.incident_id == inv.incident_id)
                .all()
            )
        pending_approvals = [a for a in actions if a.approval_required and a.approval_status == "pending_approval"]
        failed_verifications = [a for a in actions if a.verification_status == "verification_failed"]
        verified_actions = [a for a in actions if a.verification_status == "verified_contained"]

        agents_covered = sorted({e.agent_name for e in evidence})
        correlation_complete = bool(evidence)
        risk_complete = bool(inv.incident_id) or bool(evidence)

        if failed_verifications:
            status = InvestigationStatus.REOPENED.value
            verdict = AnalysisStatus.COMPLETED.value
        elif pending_critical or pending_tasks:
            status = InvestigationStatus.INVESTIGATING.value
            verdict = AnalysisStatus.COMPLETED.value
        elif pending_approvals:
            status = InvestigationStatus.AWAITING_APPROVAL.value
            verdict = AnalysisStatus.COMPLETED.value
        elif not evidence or (len(insufficient_ev) == len(evidence) and len(evidence) > 0):
            status = InvestigationStatus.AWAITING_DATA.value
            verdict = AnalysisStatus.INSUFFICIENT_DATA.value
        elif missing_telemetry and not any(e.severity in ("high", "critical") for e in evidence):
            status = InvestigationStatus.AWAITING_DATA.value
            verdict = AnalysisStatus.INSUFFICIENT_DATA.value
        elif verified_actions and not pending_approvals:
            status = InvestigationStatus.RESOLVED.value
            verdict = AnalysisStatus.COMPLETED.value
        elif inv.incident_id:
            inc = db.query(IncidentRecord).filter(IncidentRecord.incident_id == inv.incident_id).first()
            if inc and inc.status in ("resolved", "closed"):
                status = InvestigationStatus.RESOLVED.value if inc.status == "resolved" else InvestigationStatus.CLOSED.value
            else:
                status = InvestigationStatus.TRIAGING.value if not failed_tasks else InvestigationStatus.INVESTIGATING.value
            verdict = AnalysisStatus.COMPLETED.value
        else:
            status = InvestigationStatus.RESOLVED.value if not missing_telemetry else InvestigationStatus.AWAITING_DATA.value
            verdict = AnalysisStatus.COMPLETED.value if not missing_telemetry else AnalysisStatus.INSUFFICIENT_DATA.value

        checks = {
            "agents_covered": agents_covered,
            "completed_task_count": len(completed_tasks),
            "pending_task_count": len(pending_tasks),
            "pending_critical_count": len(pending_critical),
            "failed_task_count": len(failed_tasks),
            "evidence_count": len(evidence),
            "insufficient_evidence_count": len(insufficient_ev),
            "missing_telemetry_count": len(missing_telemetry),
            "conflicting_findings_count": len(conflicting_findings),
            "correlation_complete": correlation_complete,
            "risk_assessment_complete": risk_complete,
            "pending_approvals": len(pending_approvals),
            "failed_verifications": len(failed_verifications),
            "can_close": not pending_tasks and not pending_approvals and not failed_verifications and verdict == AnalysisStatus.COMPLETED.value,
        }

        inv.status = status
        inv.analysis_verdict = verdict
        inv.completion_checks_json = json.dumps(checks)
        return {"status": status, "verdict": verdict, "checks": checks}
