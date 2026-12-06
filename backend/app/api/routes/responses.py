"""Response Action Approval, Execution (Dry-Run/Live), and Verification routes."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.coordinator.response_engine import (
    approve_or_reject_action,
    ensure_response_actions_for_incident,
    execute_response_action,
    verify_response_action,
)
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.db_models import IncidentRecord, ResponseActionRecord, User

router = APIRouter(prefix="/api/responses", tags=["responses"])


class ApprovalDecisionRequest(BaseModel):
    decision: str = "approve"  # approve | reject
    note: str = ""


class ExecuteActionRequest(BaseModel):
    dry_run: bool = True


class VerifyActionRequest(BaseModel):
    containment_confirmed: bool
    details: str = ""


def _serialize_action(a: ResponseActionRecord) -> dict[str, Any]:
    return {
        "action_id": a.action_id,
        "investigation_id": a.investigation_id,
        "incident_id": a.incident_id,
        "action_type": a.action_type,
        "title": a.title,
        "target": a.target,
        "priority": a.priority,
        "risk_impact": a.risk_impact,
        "reason": a.reason,
        "expected_impact": a.expected_impact,
        "rollback_guidance": a.rollback_guidance,
        "approval_required": a.approval_required,
        "required_role": a.required_role,
        "approval_status": a.approval_status,
        "approved_by": a.approved_by,
        "approved_at": a.approved_at,
        "dry_run": a.dry_run,
        "execution_status": a.execution_status,
        "execution_result": a.execution_result,
        "verification_status": a.verification_status,
        "verification_details": a.verification_details,
        "created_at": a.created_at,
        "updated_at": a.updated_at,
    }


@router.get("/incident/{incident_id}")
def list_incident_responses(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    inc = (
        db.query(IncidentRecord)
        .filter(
            IncidentRecord.incident_id == incident_id,
            IncidentRecord.organisation_id == current_user.organisation_id,
        )
        .first()
    )
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    rows = ensure_response_actions_for_incident(db, inc)
    return [_serialize_action(r) for r in rows]


@router.post("/{action_id}/decision")
def decide_response_action(
    action_id: str,
    payload: ApprovalDecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    if payload.decision not in ("approve", "reject"):
        raise HTTPException(status_code=400, detail="Decision must be 'approve' or 'reject'")
    try:
        row = approve_or_reject_action(db, action_id, current_user, payload.decision, payload.note)
        return _serialize_action(row)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/{action_id}/execute")
def run_response_action(
    action_id: str,
    payload: ExecuteActionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    try:
        row = execute_response_action(db, action_id, current_user, dry_run=payload.dry_run)
        return _serialize_action(row)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/{action_id}/verify")
def verify_action_containment(
    action_id: str,
    payload: VerifyActionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    try:
        row = verify_response_action(
            db, action_id, current_user, payload.containment_confirmed, payload.details
        )
        return _serialize_action(row)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
