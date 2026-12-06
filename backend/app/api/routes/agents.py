"""Specialist agent health and live analysis routes."""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.agents.email_agent.analyzer import analyze_email
from app.agents.file_agent.analyzer import analyze_file
from app.agents.log_agent.analyzer import analyze_log_events
from app.agents.network_agent.analyzer import analyze_network_events
from app.collectors.local_collectors import (
    _filter_persisted_collector_events,
    _remember_collector_events,
    get_collector_capabilities,
    ingest_zeek_lines,
    run_all_collectors,
    scan_inbox_directory,
)
from app.coordinator.correlation import persist_finding_and_correlate
from app.coordinator.orchestrator import orchestrate_email_investigation, orchestrate_event_investigation
from app.core.config import settings
from app.core.security import get_current_user, get_endpoint_collector_organisation
from app.database.session import get_db
from app.models.db_models import AgentCommLog, AgentTaskRecord, EndpointDeviceRecord, EvidenceRecord, User

router = APIRouter(prefix="/api/agents", tags=["agents"])
logger = logging.getLogger(__name__)


async def _read_limited_upload(upload: UploadFile, max_bytes: int) -> bytes:
    if upload.size is not None and upload.size > max_bytes:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds the configured size limit.")
    content = bytearray()
    while len(content) <= max_bytes:
        chunk = await upload.read(min(64 * 1024, max_bytes + 1 - len(content)))
        if not chunk:
            break
        content.extend(chunk)
    if len(content) > max_bytes:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds the configured size limit.")
    return bytes(content)


def _max_upload_bytes() -> int:
    return settings.max_upload_size_mb * 1024 * 1024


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
    agent_names = {
        "email_security": "Email Security Agent",
        "file_security": "File Security Agent",
        "network_security": "Network Security Agent",
        "log_analysis": "Log Analysis Agent",
    }
    out: list[dict[str, Any]] = []
    for agent_name, display_name in agent_names.items():
        tasks = (
            db.query(AgentTaskRecord)
            .filter(
                AgentTaskRecord.organisation_id == current_user.organisation_id,
                AgentTaskRecord.agent_name == agent_name,
            )
            .order_by(AgentTaskRecord.created_at.desc())
            .limit(100)
            .all()
        )
        recent_evidence = (
            db.query(EvidenceRecord)
            .filter(
                EvidenceRecord.agent_name == agent_name,
                EvidenceRecord.organisation_id == current_user.organisation_id,
            )
            .order_by(EvidenceRecord.observed_at.desc())
            .first()
        )
        findings_count = (
            db.query(EvidenceRecord)
            .filter(
                EvidenceRecord.agent_name == agent_name,
                EvidenceRecord.organisation_id == current_user.organisation_id,
            )
            .count()
        )
        latest_task = tasks[0] if tasks else None
        if latest_task:
            last_seen = latest_task.completed_at or latest_task.created_at
        elif recent_evidence:
            last_seen = recent_evidence.observed_at
        else:
            last_seen = None
        state = "idle"
        if latest_task and latest_task.status == "running":
            state = "running"
        elif latest_task and latest_task.status in ("failed", "timeout"):
            state = "failed"
        elif recent_evidence:
            state = "observed"
        completed = (
            db.query(AgentTaskRecord)
            .filter(
                AgentTaskRecord.organisation_id == current_user.organisation_id,
                AgentTaskRecord.agent_name == agent_name,
                AgentTaskRecord.status == "completed",
            )
            .count()
        )
        failed = (
            db.query(AgentTaskRecord)
            .filter(
                AgentTaskRecord.organisation_id == current_user.organisation_id,
                AgentTaskRecord.agent_name == agent_name,
                AgentTaskRecord.status.in_(("failed", "timeout")),
            )
            .count()
        )
        average_duration = (
            db.query(func.avg(AgentTaskRecord.duration_ms))
            .filter(
                AgentTaskRecord.organisation_id == current_user.organisation_id,
                AgentTaskRecord.agent_name == agent_name,
                AgentTaskRecord.status == "completed",
            )
            .scalar()
        )
        errors = [
            {"message": task.error_message, "created_at": task.created_at}
            for task in tasks
            if task.error_message
        ][:3]
        out.append(
            {
                "agent_name": agent_name,
                "display_name": display_name,
                "status": state,
                "last_heartbeat": last_seen,
                "tasks_completed": completed,
                "failed_tasks": failed,
                "avg_processing_ms": round(average_duration) if average_duration is not None else None,
                "cpu_pct": None,
                "mem_mb": None,
                "findings_generated": findings_count,
                "recent_errors": errors,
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
    raw_bytes = await _read_limited_upload(eml_file, _max_upload_bytes()) if eml_file else None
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
    attachment_errors: list[dict[str, str]] = []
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
        except Exception as exc:
            logger.exception("Email attachment analysis failed for %s", att.get("filename", "unknown"))
            attachment_errors.append(
                {
                    "filename": str(att.get("filename", "unknown")),
                    "error": str(exc),
                }
            )

    return {
        "finding": result["finding"].model_dump(),
        "incident_id": ev.incident_id,
        "email_details": result["email_details"],
        "attachment_findings": attachment_findings,
        "attachment_errors": attachment_errors,
    }


@router.post("/file/analyze")
async def run_file_analysis(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    content = await _read_limited_upload(file, _max_upload_bytes())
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
    is_synthetic: bool = False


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
        data_origin="SIMULATED" if payload.is_synthetic else "MANUAL",
        is_synthetic=payload.is_synthetic,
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
    if current_user.role not in ("admin", "platform_owner"):
        raise HTTPException(status_code=403, detail="Administrator role required")
    if current_user.organisation_id != settings.local_data_organisation_id:
        raise HTTPException(status_code=403, detail="This workspace is not configured for local host collection.")
    return get_collector_capabilities()


@router.post("/collectors/scan-inbox")
def collector_scan_inbox(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    if current_user.role not in ("admin", "platform_owner"):
        raise HTTPException(status_code=403, detail="Administrator role required")
    if current_user.organisation_id != settings.local_data_organisation_id:
        raise HTTPException(status_code=403, detail="This workspace is not configured for local host collection.")
    return scan_inbox_directory(db=db, organisation_id=current_user.organisation_id)


@router.post("/collectors/run-all")
def collector_run_all(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    if current_user.role not in ("admin", "platform_owner"):
        raise HTTPException(status_code=403, detail="Administrator role required")
    if current_user.organisation_id != settings.local_data_organisation_id:
        raise HTTPException(status_code=403, detail="This workspace is not configured for local host collection.")
    return run_all_collectors(db=db, organisation_id=current_user.organisation_id)


@router.post("/collectors/zeek")
def collector_ingest_zeek(
    payload: ZeekIngestRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return ingest_zeek_lines(db=db, lines=payload.lines, organisation_id=current_user.organisation_id)


class CollectorHeartbeatRequest(BaseModel):
    device_id: str = Field(min_length=1, max_length=64)
    hostname: str = Field(min_length=1, max_length=120)
    os: str = Field(min_length=1, max_length=80)
    ip_address: str = "127.0.0.1"
    user_email: str = ""


class EndpointTelemetryBatch(BaseModel):
    device_id: str = Field(min_length=1, max_length=64)
    hostname: str = Field(min_length=1, max_length=120)
    collector_version: str = Field(default="1.0.0", max_length=24)
    log_events: list[dict[str, Any]] = Field(default_factory=list, max_length=100)
    network_events: list[dict[str, Any]] = Field(default_factory=list, max_length=200)
    permission_status: str = Field(default="unreported", max_length=48)
    collection_errors: list[str] = Field(default_factory=list, max_length=20)


@router.post("/collectors/heartbeat")
def collector_heartbeat(
    payload: CollectorHeartbeatRequest,
    db: Session = Depends(get_db),
    organisation_id: str = Depends(get_endpoint_collector_organisation),
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    namespaced_id = "DEV-" + __import__("hashlib").sha256(
        f"{organisation_id}:{payload.device_id}".encode("utf-8")
    ).hexdigest()[:24].upper()
    dev = (
        db.query(EndpointDeviceRecord)
        .filter(
            EndpointDeviceRecord.id == namespaced_id,
            EndpointDeviceRecord.organisation_id == organisation_id,
        )
        .first()
    )
    if not dev:
        dev = EndpointDeviceRecord(
            id=namespaced_id,
            hostname=payload.hostname,
            os=payload.os,
            ip_address=payload.ip_address,
            user_email=payload.user_email or "",
            status="online",
            last_seen=now,
            organisation_id=organisation_id,
        )
        db.add(dev)
    else:
        dev.hostname = payload.hostname
        dev.os = payload.os
        dev.ip_address = payload.ip_address
        dev.status = "online"
        dev.last_seen = now
    db.commit()
    _update_endpoint_collector_health(db, organisation_id, now, events_delta=0)
    return {"status": "online", "device_id": dev.id, "last_seen": now.isoformat()}


@router.post("/collectors/ingest")
def collector_ingest_batch(
    payload: EndpointTelemetryBatch,
    db: Session = Depends(get_db),
    organisation_id: str = Depends(get_endpoint_collector_organisation),
) -> dict[str, Any]:
    import hashlib

    created_findings: list[str] = []
    correlated_incidents: list[str] = []
    skipped_duplicates = 0
    log_events, log_event_keys = _filter_persisted_collector_events(
        db,
        organisation_id,
        payload.device_id,
        f"endpoint_log:{payload.collector_version}",
        payload.log_events,
    )
    skipped_duplicates += len(payload.log_events) - len(log_events)
    network_events, network_event_keys = _filter_persisted_collector_events(
        db,
        organisation_id,
        payload.device_id,
        f"endpoint_network:{payload.collector_version}",
        payload.network_events,
    )
    skipped_duplicates += len(payload.network_events) - len(network_events)

    if log_events:
        log_res = analyze_log_events(
            events=log_events,
            organisation_id=organisation_id,
            source_id=f"COLLECTOR-{payload.device_id}",
        )
        log_res["finding"].data_origin = "LIVE"
        log_hash = hashlib.sha256(
            f"{organisation_id}:{payload.device_id}:log:".encode("utf-8")
            + json.dumps(log_events, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        log_res["finding"].hash_ref = log_hash
        existing = (
            db.query(EvidenceRecord)
            .filter(
                EvidenceRecord.organisation_id == organisation_id,
                EvidenceRecord.hash_ref == log_hash,
            )
            .first()
        )
        if not existing:
            ev = persist_finding_and_correlate(db, log_res["finding"])
            created_findings.append(ev.finding_id)
            if ev.incident_id:
                correlated_incidents.append(ev.incident_id)
        _remember_collector_events(
            db,
            organisation_id,
            payload.device_id,
            f"endpoint_log:{payload.collector_version}",
            log_events,
            log_event_keys,
        )

    if network_events:
        net_res = analyze_network_events(
            events=network_events,
            organisation_id=organisation_id,
            source_id=f"COLLECTOR-{payload.device_id}",
        )
        net_res["finding"].data_origin = "LIVE"
        net_hash = hashlib.sha256(
            f"{organisation_id}:{payload.device_id}:network:".encode("utf-8")
            + json.dumps(network_events, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        net_res["finding"].hash_ref = net_hash
        existing = (
            db.query(EvidenceRecord)
            .filter(
                EvidenceRecord.organisation_id == organisation_id,
                EvidenceRecord.hash_ref == net_hash,
            )
            .first()
        )
        if not existing:
            ev = persist_finding_and_correlate(db, net_res["finding"])
            created_findings.append(ev.finding_id)
            if ev.incident_id:
                correlated_incidents.append(ev.incident_id)
        _remember_collector_events(
            db,
            organisation_id,
            payload.device_id,
            f"endpoint_network:{payload.collector_version}",
            network_events,
            network_event_keys,
        )

    error_summary = "; ".join(payload.collection_errors)[:1000]
    permission_limited = payload.permission_status in ("limited_non_admin", "denied")
    collection_failed = (
        payload.permission_status in ("error", "partial")
        or bool(payload.collection_errors) and not permission_limited
    )
    health_error = error_summary or (
        "Windows event log permissions are limited"
        if permission_limited
        else "One or more endpoint collectors reported an error"
        if collection_failed
        else ""
    )
    _update_endpoint_collector_health(
        db,
        organisation_id,
        datetime.now(timezone.utc),
        events_delta=len(log_events) + len(network_events),
        permission_status=payload.permission_status,
        last_error=health_error,
        permission_limited=permission_limited,
        collection_failed=collection_failed,
    )

    return {
        "device_id": payload.device_id,
        "findings_created": created_findings,
        "incidents_linked": sorted(set(correlated_incidents)),
        "events_skipped_duplicates": skipped_duplicates,
        "permission_status": payload.permission_status,
        "collection_errors": payload.collection_errors,
    }


def _update_endpoint_collector_health(
    db: Session,
    organisation_id: str,
    now: datetime,
    events_delta: int,
    permission_status: str = "reported_by_agent",
    last_error: str = "",
    permission_limited: bool = False,
    collection_failed: bool = False,
) -> None:
    from app.models.db_models import CollectorHealthRecord

    collector_id = f"{organisation_id}:endpoint_agent"
    row = (
        db.query(CollectorHealthRecord)
        .filter(CollectorHealthRecord.collector_id == collector_id)
        .first()
    )
    if row is None:
        legacy_row = (
            db.query(CollectorHealthRecord)
            .filter(
                CollectorHealthRecord.collector_id == "endpoint_agent",
                CollectorHealthRecord.organisation_id == organisation_id,
            )
            .first()
        )
        if legacy_row is not None:
            legacy_row.collector_id = collector_id
            row = legacy_row
    if row is None:
        row = CollectorHealthRecord(
            collector_id=collector_id,
            organisation_id=organisation_id,
            name="ERI Endpoint Collector",
            configured=True,
            authenticated=True,
            running=True,
            health_state=(
                "permission_limited"
                if permission_limited
                else "collection_error"
                if collection_failed
                else "connected_collecting"
                if events_delta
                else "connected_no_new_events"
            ),
            permission_status=permission_status,
            last_heartbeat=now,
            last_success=now if not last_error else None,
            last_error=last_error,
            events_collected_total=events_delta,
            capabilities_json=json.dumps(["windows_event_records", "tcp_connection_metadata"]),
        )
        db.add(row)
    else:
        row.configured = True
        row.authenticated = True
        row.running = True
        row.health_state = (
            "permission_limited"
            if permission_limited
            else "collection_error"
            if collection_failed
            else "connected_collecting"
            if events_delta
            else "connected_no_new_events"
        )
        row.permission_status = permission_status
        row.last_heartbeat = now
        if not last_error:
            row.last_success = now
        row.last_error = last_error
        row.events_collected_total += events_delta
    db.commit()
