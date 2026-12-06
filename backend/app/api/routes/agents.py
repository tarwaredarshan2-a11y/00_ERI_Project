"""Specialist agent health and live analysis routes."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.agents.email_agent.analyzer import analyze_email
from app.agents.file_agent.analyzer import analyze_file
from app.agents.log_agent.analyzer import analyze_log_events
from app.agents.network_agent.analyzer import analyze_network_events
from app.collectors.local_collectors import (
    get_collector_capabilities,
    ingest_zeek_lines,
    run_all_collectors,
    scan_inbox_directory,
)
from app.coordinator.correlation import persist_finding_and_correlate
from app.coordinator.orchestrator import orchestrate_email_investigation, orchestrate_event_investigation
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.db_models import AgentCommLog, AgentStatusRecord, EndpointDeviceRecord, EvidenceRecord, User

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
    attachment_findings: list[dict[str, Any]] = []
    recipient_addr = result["email_details"].get("recipient", "")
    for att in result.get("attachment_payloads", [])[:3]:
        try:
            f_res = analyze_file(
                filename=att["filename"],
                content=att["content"],
                organisation_id=current_user.organisation_id,
                source_id="SRC-EMAIL-ATTACHMENT",
            )
            if recipient_addr:
                f_res["finding"].entities["user"] = recipient_addr
            if ev.incident_id:
                f_res["finding"].incident_id = ev.incident_id
            ev_att = persist_finding_and_correlate(db, f_res["finding"])
            if not ev.incident_id and ev_att.incident_id:
                ev.incident_id = ev_att.incident_id
            attachment_findings.append(f_res["finding"].model_dump())
        except Exception:
            pass

    return {
        "finding": result["finding"].model_dump(),
        "incident_id": ev.incident_id,
        "email_details": result["email_details"],
        "attachment_findings": attachment_findings,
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
    orch = orchestrate_event_investigation(
        db=db,
        organisation_id=current_user.organisation_id,
        event_type="network",
        payload={"events": payload.events, "source_id": payload.source_id},
        source_id=payload.source_id,
        source_type="manual_network_analyze",
        title=f"Network flow investigation ({len(payload.events)} events)",
    )
    return {
        "finding": orch["primary_finding"],
        "incident_id": orch["incident_id"],
        "investigation_id": orch["investigation_id"],
        "followup_findings": orch["followup_findings"],
        "tasks": orch["tasks"],
        "proposals": orch["proposals"],
        "anomalies": orch["primary_finding"].get("summary", "").split("; ") if orch["primary_finding"] else [],
        "events_analysed": len(payload.events),
    }


@router.post("/log/analyze")
def run_log_analysis(
    payload: LogAnalyzeRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    if not payload.events:
        raise HTTPException(status_code=400, detail="At least one endpoint log event is required")
    orch = orchestrate_event_investigation(
        db=db,
        organisation_id=current_user.organisation_id,
        event_type="endpoint_log",
        payload={"events": payload.events, "source_id": payload.source_id},
        source_id=payload.source_id,
        source_type="manual_log_analyze",
        title=f"Endpoint log investigation ({len(payload.events)} events)",
    )
    return {
        "finding": orch["primary_finding"],
        "incident_id": orch["incident_id"],
        "investigation_id": orch["investigation_id"],
        "followup_findings": orch["followup_findings"],
        "tasks": orch["tasks"],
        "proposals": orch["proposals"],
        "detections": orch["primary_finding"].get("summary", "").split("; ") if orch["primary_finding"] else [],
        "events_processed": len(payload.events),
    }


class OrchestrateEmailRequest(BaseModel):
    sender: str | None = None
    recipient: str | None = None
    subject: str | None = None
    body: str | None = None
    auth_results_header: str | None = None


class ZeekIngestRequest(BaseModel):
    lines: list[str]


@router.post("/orchestrate")
def run_bounded_orchestration(
    payload: OrchestrateEmailRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return orchestrate_email_investigation(
        db=db,
        organisation_id=current_user.organisation_id,
        sender=payload.sender,
        recipient=payload.recipient,
        subject=payload.subject,
        body=payload.body,
        auth_results_header=payload.auth_results_header,
    )


@router.get("/comm-logs")
def list_comm_logs(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    rows = (
        db.query(AgentCommLog)
        .filter(AgentCommLog.organisation_id == current_user.organisation_id)
        .order_by(AgentCommLog.created_at.desc())
        .limit(50)
        .all()
    )
    return [
        {
            "id": r.id,
            "orchestration_id": r.orchestration_id,
            "step_order": r.step_order,
            "from_agent": r.from_agent,
            "to_agent": r.to_agent,
            "indicator_type": r.indicator_type,
            "indicator_value": r.indicator_value,
            "status": r.status,
            "reason": r.reason,
            "duration_ms": r.duration_ms,
            "created_at": r.created_at,
        }
        for r in rows
    ]


@router.get("/collectors/status")
def collector_status(current_user: User = Depends(get_current_user)) -> dict[str, Any]:
    return get_collector_capabilities()


@router.post("/collectors/scan-inbox")
def collector_scan_inbox(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return scan_inbox_directory(db=db, organisation_id=current_user.organisation_id)


@router.post("/collectors/run-all")
def collector_run_all(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return run_all_collectors(db=db, organisation_id=current_user.organisation_id)


@router.post("/collectors/zeek")
def collector_ingest_zeek(
    payload: ZeekIngestRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return ingest_zeek_lines(db=db, lines=payload.lines, organisation_id=current_user.organisation_id)


class CollectorHeartbeatRequest(BaseModel):
    device_id: str
    hostname: str
    os: str
    ip_address: str = "127.0.0.1"
    user_email: str = ""


class EndpointTelemetryBatch(BaseModel):
    device_id: str
    hostname: str
    collector_version: str = "1.0.0"
    log_events: list[dict[str, Any]] = Field(default_factory=list)
    network_events: list[dict[str, Any]] = Field(default_factory=list)


@router.post("/collectors/heartbeat")
def collector_heartbeat(
    payload: CollectorHeartbeatRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    dev = (
        db.query(EndpointDeviceRecord)
        .filter(
            EndpointDeviceRecord.id == payload.device_id,
            EndpointDeviceRecord.organisation_id == current_user.organisation_id,
        )
        .first()
    )
    if not dev:
        dev = EndpointDeviceRecord(
            id=payload.device_id,
            hostname=payload.hostname,
            os=payload.os,
            ip_address=payload.ip_address,
            user_email=payload.user_email or current_user.email,
            status="online",
            last_seen=now,
            organisation_id=current_user.organisation_id,
        )
        db.add(dev)
    else:
        dev.hostname = payload.hostname
        dev.os = payload.os
        dev.ip_address = payload.ip_address
        dev.status = "online"
        dev.last_seen = now
    db.commit()
    return {"status": "online", "device_id": dev.id, "last_seen": now.isoformat()}


@router.post("/collectors/ingest")
def collector_ingest_batch(
    payload: EndpointTelemetryBatch,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    created_findings: list[str] = []
    correlated_incidents: list[str] = []

    if payload.log_events:
        log_res = analyze_log_events(
            events=payload.log_events,
            organisation_id=current_user.organisation_id,
            source_id=f"COLLECTOR-{payload.device_id}",
        )
        ev = persist_finding_and_correlate(db, log_res["finding"])
        created_findings.append(ev.finding_id)
        if ev.incident_id:
            correlated_incidents.append(ev.incident_id)

    if payload.network_events:
        net_res = analyze_network_events(
            events=payload.network_events,
            organisation_id=current_user.organisation_id,
            source_id=f"COLLECTOR-{payload.device_id}",
        )
        ev = persist_finding_and_correlate(db, net_res["finding"])
        created_findings.append(ev.finding_id)
        if ev.incident_id:
            correlated_incidents.append(ev.incident_id)

    return {
        "device_id": payload.device_id,
        "findings_created": created_findings,
        "incidents_linked": sorted(set(correlated_incidents)),
    }
