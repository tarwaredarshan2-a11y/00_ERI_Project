"""Specialist agent health and live analysis routes."""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.agents.email_agent.analyzer import analyze_email
from app.agents.file_agent.analyzer import analyze_file
from app.agents.log_agent.analyzer import analyze_log_events
from app.agents.network_agent.analyzer import analyze_network_events
from app.coordinator.correlation import persist_finding_and_correlate
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.db_models import AgentStatusRecord, EvidenceRecord, User

router = APIRouter(prefix="/api/agents", tags=["agents"])


class NetworkAnalyzeRequest(BaseModel):
    events: list[dict[str, Any]]
    source_id: str = "SRC-NET-MANUAL"


class LogAnalyzeRequest(BaseModel):
    events: list[dict[str, Any]]
    source_id: str = "SRC-LOG-MANUAL"


@router.get("")
def list_agents(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    agents = db.query(AgentStatusRecord).all()
    out: list[dict[str, Any]] = []
    for a in agents:
        findings_count = (
            db.query(EvidenceRecord)
            .filter(
                EvidenceRecord.agent_name == a.agent_name,
                EvidenceRecord.organisation_id == current_user.organisation_id,
            )
            .count()
        )
        out.append(
            {
                "agent_name": a.agent_name,
                "display_name": a.display_name,
                "status": a.status,
                "last_heartbeat": a.last_heartbeat,
                "tasks_completed": a.tasks_completed,
                "failed_tasks": a.failed_tasks,
                "avg_processing_ms": a.avg_processing_ms,
                "cpu_pct": a.cpu_pct,
                "mem_mb": a.mem_mb,
                "findings_generated": findings_count,
                "recent_errors": json.loads(a.recent_errors_json or "[]"),
            }
        )
    return out


@router.post("/email/analyze")
async def run_email_analysis(
    eml_file: UploadFile | None = File(None),
    sender: str | None = Form(None),
    recipient: str | None = Form(None),
    subject: str | None = Form(None),
    body: str | None = Form(None),
    auth_results_header: str | None = Form(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    raw_bytes = await eml_file.read() if eml_file else None
    result = analyze_email(
        raw_eml=raw_bytes,
        sender=sender,
        recipient=recipient,
        subject=subject,
        body=body,
        auth_results_header=auth_results_header,
        organisation_id=current_user.organisation_id,
    )
    ev = persist_finding_and_correlate(db, result["finding"])
    return {
        "finding": result["finding"].model_dump(),
        "incident_id": ev.incident_id,
        "email_details": result["email_details"],
    }


@router.post("/file/analyze")
async def run_file_analysis(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    content = await file.read()
    try:
        result = analyze_file(
            filename=file.filename or "upload.bin",
            content=content,
            organisation_id=current_user.organisation_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    ev = persist_finding_and_correlate(db, result["finding"])
    return {
        "finding": result["finding"].model_dump(),
        "incident_id": ev.incident_id,
        "file_details": result["file_details"],
    }


@router.post("/network/analyze")
def run_network_analysis(
    payload: NetworkAnalyzeRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    if not payload.events:
        raise HTTPException(status_code=400, detail="At least one network event is required")
    result = analyze_network_events(
        events=payload.events,
        organisation_id=current_user.organisation_id,
        source_id=payload.source_id,
    )
    ev = persist_finding_and_correlate(db, result["finding"])
    return {
        "finding": result["finding"].model_dump(),
        "incident_id": ev.incident_id,
        "anomalies": result["anomalies"],
        "events_analysed": result["events_analysed"],
    }


@router.post("/log/analyze")
def run_log_analysis(
    payload: LogAnalyzeRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    if not payload.events:
        raise HTTPException(status_code=400, detail="At least one endpoint log event is required")
    result = analyze_log_events(
        events=payload.events,
        organisation_id=current_user.organisation_id,
        source_id=payload.source_id,
    )
    ev = persist_finding_and_correlate(db, result["finding"])
    return {
        "finding": result["finding"].model_dump(),
        "incident_id": ev.incident_id,
        "detections": result["detections"],
        "events_processed": result["events_processed"],
    }
