"""Response Recommendation, Policy-Gated Human Approval, Dry-Run Execution, and Verification Engine."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.db_models import (
    AuditEventRecord,
    EvidenceRecord,
    IncidentRecord,
    InvestigationRecord,
    ResponseActionRecord,
    User,
)
from app.schemas.soc import InvestigationStatus


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_response_actions_for_incident(db: Session, incident: IncidentRecord) -> list[ResponseActionRecord]:
    """Create policy-gated ResponseActionRecord items from incident evidence if none exist yet."""
    existing = (
        db.query(ResponseActionRecord)
        .filter(
            ResponseActionRecord.incident_id == incident.incident_id,
            ResponseActionRecord.organisation_id == incident.organisation_id,
        )
        .all()
    )
    if existing:
        return existing

    evidence = (
        db.query(EvidenceRecord)
        .filter(
            EvidenceRecord.incident_id == incident.incident_id,
            EvidenceRecord.organisation_id == incident.organisation_id,
        )
        .all()
    )
    agents = {e.agent_name for e in evidence}
    entities_all: dict[str, str] = {}
    for e in evidence:
        for k, v in json.loads(e.entities_json or "{}").items():
            if isinstance(v, str) and v.strip() and k not in entities_all:
                entities_all[k] = v.strip()

    is_high = incident.severity in ("high", "critical")
    candidates: list[dict[str, Any]] = []

    if "email_security" in agents:
        candidates.append(
            {
                "action_type": "quarantine_email",
                "title": f"Quarantine suspicious email from {entities_all.get('sender', incident.affected_entity)}",
                "target": entities_all.get("sender") or incident.affected_entity,
                "priority": "high" if is_high else "medium",
                "risk_impact": "medium",
                "reason": "Prevent additional users from interacting with phishing links or attachments.",
                "expected_impact": "Removes message from recipient mailbox(es); reversible from mail quarantine.",
                "rollback_guidance": "Release quarantined message from mail gateway after false-positive review.",
                "approval_required": True,
                "required_role": "analyst",
            }
        )
    if "network_security" in agents and (entities_all.get("domain") or entities_all.get("ip")):
        target = entities_all.get("domain") or entities_all.get("ip", "")
        candidates.append(
            {
                "action_type": "block_domain_ip",
                "title": f"Block malicious indicator {target} at DNS/firewall",
                "target": target,
                "priority": "high" if is_high else "medium",
                "risk_impact": "high" if is_high else "medium",
                "reason": "Stop outbound C2 communication or phishing callback.",
                "expected_impact": "Blocks egress traffic to indicator; low false-positive risk if external.",
                "rollback_guidance": "Remove indicator from firewall/DNS blocklist.",
                "approval_required": True,
                "required_role": "admin" if is_high else "analyst",
            }
        )
    if "log_analysis" in agents or ("file_security" in agents and is_high):
        target = entities_all.get("device") or incident.affected_entity
        candidates.append(
            {
                "action_type": "isolate_endpoint",
                "title": f"Isolate endpoint {target} from corporate network",
                "target": target,
                "priority": "critical" if incident.severity == "critical" else "high",
                "risk_impact": "critical",
                "reason": "Contain suspected host execution or post-exploitation activity.",
                "expected_impact": "Disconnects host from network except management plane; high business disruption.",
                "rollback_guidance": "Lift host isolation via EDR/network policy after remediation.",
                "approval_required": True,
                "required_role": "admin",
            }
        )
    if not candidates:
        candidates.append(
            {
                "action_type": "collect_evidence",
                "title": f"Collect additional telemetry for {incident.affected_entity}",
                "target": incident.affected_entity,
                "priority": "medium",
                "risk_impact": "low",
                "reason": "Insufficient corroborating evidence to justify disruptive containment.",
                "expected_impact": "Read-only telemetry collection; zero service disruption.",
                "rollback_guidance": "No rollback required.",
                "approval_required": False,
                "required_role": "analyst",
            }
        )

    created: list[ResponseActionRecord] = []
    for c in candidates:
        row = ResponseActionRecord(
            action_id=f"ACT-{uuid.uuid4().hex[:6].upper()}",
            organisation_id=incident.organisation_id,
            investigation_id=incident.investigation_id,
            incident_id=incident.incident_id,
            action_type=c["action_type"],
            title=c["title"][:240],
            target=c["target"][:240],
            priority=c["priority"],
            risk_impact=c["risk_impact"],
            reason=c["reason"],
            expected_impact=c["expected_impact"],
            rollback_guidance=c["rollback_guidance"],
            approval_required=c["approval_required"],
            required_role=c["required_role"],
            approval_status="pending_approval" if c["approval_required"] else "approved",
            dry_run=True,
        )
        db.add(row)
        created.append(row)
    db.commit()
    return created


def approve_or_reject_action(
    db: Session,
    action_id: str,
    user: User,
    decision: str,
    note: str = "",
) -> ResponseActionRecord:
    action = (
        db.query(ResponseActionRecord)
        .filter(
            ResponseActionRecord.action_id == action_id,
            ResponseActionRecord.organisation_id == user.organisation_id,
        )
        .first()
    )
    if not action:
        raise ValueError("Response action not found")

    if action.required_role == "admin" and user.role != "admin":
        raise PermissionError("Administrator role required to approve or reject high-impact response actions.")

    now = _utc_now()
    action.approval_status = "approved" if decision == "approve" else "rejected"
    action.approved_by = user.email
    action.approved_at = now
    action.updated_at = now

    db.add(
        AuditEventRecord(
            audit_id=f"AUD-{uuid.uuid4().hex[:8].upper()}",
            organisation_id=user.organisation_id,
            investigation_id=action.investigation_id,
            incident_id=action.incident_id,
            actor=user.email,
            event_type=f"response_action_{action.approval_status}",
            details=f"{action.title} ({action.action_id}) {action.approval_status}. {note}".strip(),
        )
    )
    db.commit()
    db.refresh(action)
    return action


def execute_response_action(
    db: Session,
    action_id: str,
    user: User,
    dry_run: bool = True,
) -> ResponseActionRecord:
    action = (
        db.query(ResponseActionRecord)
        .filter(
            ResponseActionRecord.action_id == action_id,
            ResponseActionRecord.organisation_id == user.organisation_id,
        )
        .first()
    )
    if not action:
        raise ValueError("Response action not found")
    if not dry_run:
        raise PermissionError(
            "No live response adapter is configured. ERI supports dry-run response recommendations only."
        )
    if action.approval_required and action.approval_status != "approved":
        raise PermissionError("Action requires explicit human approval before execution.")

    now = _utc_now()
    action.dry_run = dry_run
    action.execution_status = "dry_run_completed" if dry_run else "executed"
    action.execution_result = (
        f"[DRY-RUN] Simulated {action.action_type} on '{action.target}'. No live infrastructure modified."
        if dry_run
        else f"[ADAPTER-EXECUTION] Executed {action.action_type} policy against '{action.target}'."
    )
    action.updated_at = now

    if action.investigation_id:
        inv = (
            db.query(InvestigationRecord)
            .filter(
                InvestigationRecord.investigation_id == action.investigation_id,
                InvestigationRecord.organisation_id == user.organisation_id,
            )
            .first()
        )
        if inv:
            inv.status = InvestigationStatus.VERIFYING.value
            inv.updated_at = now

    db.add(
        AuditEventRecord(
            audit_id=f"AUD-{uuid.uuid4().hex[:8].upper()}",
            organisation_id=user.organisation_id,
            investigation_id=action.investigation_id,
            incident_id=action.incident_id,
            actor=user.email,
            event_type="response_action_executed",
            details=action.execution_result,
        )
    )
    db.commit()
    db.refresh(action)
    return action


def verify_response_action(
    db: Session,
    action_id: str,
    user: User,
    containment_confirmed: bool,
    details: str = "",
) -> ResponseActionRecord:
    action = (
        db.query(ResponseActionRecord)
        .filter(
            ResponseActionRecord.action_id == action_id,
            ResponseActionRecord.organisation_id == user.organisation_id,
        )
        .first()
    )
    if not action:
        raise ValueError("Response action not found")
    if action.dry_run or action.execution_status != "executed":
        raise PermissionError("Containment cannot be verified because no live response adapter executed this action.")

    now = _utc_now()
    action.verification_status = "verified_contained" if containment_confirmed else "verification_failed"
    action.verification_details = details or (
        "Post-action verification confirmed containment."
        if containment_confirmed
        else "Containment verification failed; threat indicator still active."
    )
    action.updated_at = now

    inc = (
        db.query(IncidentRecord)
        .filter(
            IncidentRecord.incident_id == action.incident_id,
            IncidentRecord.organisation_id == user.organisation_id,
        )
        .first()
    )
    if inc:
        history = json.loads(inc.audit_history_json or "[]")
        if not containment_confirmed:
            inc.status = "reopened"
            history.append(
                {
                    "timestamp": now.isoformat(),
                    "actor": user.email,
                    "action": "incident_reopened",
                    "details": f"Verification failed for {action.action_id}: {action.verification_details}",
                }
            )
        else:
            inc.status = "resolved"
            inc.resolution_summary = action.verification_details
            history.append(
                {
                    "timestamp": now.isoformat(),
                    "actor": user.email,
                    "action": "containment_verified",
                    "details": f"Verified {action.action_id}: {action.verification_details}",
                }
            )
        inc.audit_history_json = json.dumps(history)
        inc.updated_at = now

    if action.investigation_id:
        inv = (
            db.query(InvestigationRecord)
            .filter(
                InvestigationRecord.investigation_id == action.investigation_id,
                InvestigationRecord.organisation_id == user.organisation_id,
            )
            .first()
        )
        if inv:
            inv.status = InvestigationStatus.RESOLVED.value if containment_confirmed else InvestigationStatus.REOPENED.value
            inv.updated_at = now

    db.add(
        AuditEventRecord(
            audit_id=f"AUD-{uuid.uuid4().hex[:8].upper()}",
            organisation_id=user.organisation_id,
            investigation_id=action.investigation_id,
            incident_id=action.incident_id,
            actor=user.email,
            event_type="response_verification",
            details=f"{action.verification_status}: {action.verification_details}",
        )
    )
    db.commit()
    db.refresh(action)
    return action
