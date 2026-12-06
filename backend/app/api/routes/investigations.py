"""Investigation Workspace, Event Ingestion, Task History, and Source Health routes."""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.agents.registry import DEFAULT_AGENT_REGISTRY
from app.coordinator.correlation import build_correlation_graph
from app.coordinator.supervisor import InvestigationSupervisor
from app.core.config import resolve_local_data_organisation_id, settings
from app.core.security import get_current_user
from app.database.seed import seed_replay_scenario_data
from app.database.session import get_db
from app.ingestion.adapters import get_data_source_health, normalize_ingestion_event
from app.models.db_models import (
    AgentMessageRecord,
    AgentTaskProposalRecord,
    AgentTaskRecord,
    AuditEventRecord,
    CollectorHealthRecord,
    EvidenceRecord,
    InvestigationRecord,
    NetworkInterfaceRecord,
    NetworkSessionRecord,
    User,
)

router = APIRouter(prefix="/api", tags=["investigations"])


class IngestEventRequest(BaseModel):
    event_type: str
    payload: dict[str, Any] = Field(default_factory=dict)
    source_id: str = "SRC-API-INGEST"
    source_type: str = "api_adapter"
    title: str | None = None
    is_synthetic: bool = False
    timestamp: str | None = None
    auto_investigate: bool = True


@router.get("/sources/health")
def data_sources_health(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    base = get_data_source_health()
    local_source_ids = {
        "drop_folder_watcher",
        "imap_mailbox",
        "host_netstat",
        "windows_event_log",
        "endpoint_collector",
    }
    configured_for_user = current_user.organisation_id == resolve_local_data_organisation_id()
    if not configured_for_user:
        for item in base:
            if item["id"] in local_source_ids:
                item.update(
                    {
                        "status": "not_assigned",
                        "mode": "tenant_isolated",
                        "details": "Host-level telemetry is not assigned to this workspace.",
                    }
                )
    persisted = {
        r.collector_id: r
        for r in db.query(CollectorHealthRecord)
        .filter(CollectorHealthRecord.organisation_id == current_user.organisation_id)
        .all()
    }
    for item in base:
        cid = {
            "drop_folder_watcher": "folder_watcher",
            "imap_mailbox": "imap_email_poller",
            "host_netstat": "host_network_snapshot",
            "windows_event_log": "windows_event_collector",
            "endpoint_collector": "endpoint_agent",
        }.get(item["id"], item["id"])
        rec = persisted.get(f"{current_user.organisation_id}:{cid}") or persisted.get(cid)
        if rec and configured_for_user:
            item.update(
                {
                    "configured": rec.configured,
                    "authenticated": rec.authenticated,
                    "running": rec.running,
                    "health_state": rec.health_state,
                    "permission_status": rec.permission_status,
                    "last_heartbeat": rec.last_heartbeat,
                    "last_success": rec.last_success,
                    "last_error": rec.last_error,
                    "events_collected_total": rec.events_collected_total,
                    "capabilities": json.loads(rec.capabilities_json or "[]"),
                }
            )
    gmail_rec = persisted.get(f"{current_user.organisation_id}:gmail_oauth_poller")
    if gmail_rec:
        base.append(
            {
                "id": "gmail_oauth_poller",
                "name": gmail_rec.name,
                "status": "live" if gmail_rec.health_state in ("connected_collecting", "connected_no_new_events") else gmail_rec.health_state,
                "mode": "live_oauth",
                "details": gmail_rec.last_error or "Read-only Gmail OAuth mailbox polling with history cursor sync.",
                "configured": gmail_rec.configured,
                "authenticated": gmail_rec.authenticated,
                "running": gmail_rec.running,
                "health_state": gmail_rec.health_state,
                "permission_status": gmail_rec.permission_status,
                "last_heartbeat": gmail_rec.last_heartbeat,
                "last_success": gmail_rec.last_success,
                "last_error": gmail_rec.last_error,
                "events_collected_total": gmail_rec.events_collected_total,
                "capabilities": json.loads(gmail_rec.capabilities_json or "[]"),
            }
        )
    return base


@router.get("/networks")
def list_networks_and_sessions(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    ifaces = (
        db.query(NetworkInterfaceRecord)
        .filter(NetworkInterfaceRecord.organisation_id == current_user.organisation_id)
        .all()
    )
    sessions = (
        db.query(NetworkSessionRecord)
        .filter(NetworkSessionRecord.organisation_id == current_user.organisation_id)
        .order_by(NetworkSessionRecord.observed_at.desc())
        .limit(50)
        .all()
    )
    return {
        "interfaces": [
            {
                "id": i.id,
                "hostname": i.hostname,
                "interface_name": i.interface_name,
                "ip_address": i.ip_address,
                "subnet_prefix": i.subnet_prefix,
                "gateway": i.gateway,
                "status": i.status,
                "last_seen": i.last_seen,
            }
            for i in ifaces
        ],
        "sessions": [
            {
                "session_id": s.session_id,
                "hostname": s.hostname,
                "src_ip": s.src_ip,
                "dst_ip": s.dst_ip,
                "dst_port": s.dst_port,
                "protocol": s.protocol,
                "domain": s.domain,
                "visibility_scope": s.visibility_scope,
                "observed_at": s.observed_at,
            }
            for s in sessions
        ],
    }


@router.post("/replay/load")
def load_scenario_replay(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Explicitly load recorded scenario replay data for demonstration/testing (never auto-loaded in live mode)."""
    added = seed_replay_scenario_data(db)
    return {"mode": "RECORDED_DATA", **added}


@router.get("/agents/capabilities")
def agent_capabilities(current_user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    return [c.model_dump() for c in DEFAULT_AGENT_REGISTRY.list_agents()]


@router.get("/agents/activity")
def agent_activity_monitor(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    tasks = (
        db.query(AgentTaskRecord)
        .filter(AgentTaskRecord.organisation_id == current_user.organisation_id)
        .order_by(AgentTaskRecord.created_at.desc())
        .limit(50)
        .all()
    )
    proposals = (
        db.query(AgentTaskProposalRecord)
        .filter(AgentTaskProposalRecord.organisation_id == current_user.organisation_id)
        .order_by(AgentTaskProposalRecord.created_at.desc())
        .limit(50)
        .all()
    )
    return {
        "tasks": [
            {
                "task_id": t.task_id,
                "investigation_id": t.investigation_id,
                "agent_name": t.agent_name,
                "task_type": t.task_type,
                "indicator_type": t.indicator_type,
                "indicator_value": t.indicator_value,
                "priority": t.priority,
                "depth": t.depth,
                "status": t.status,
                "result_finding_id": t.result_finding_id,
                "error_message": t.error_message,
                "duration_ms": t.duration_ms,
                "created_at": t.created_at,
            }
            for t in tasks
        ],
        "proposals": [
            {
                "proposal_id": p.proposal_id,
                "investigation_id": p.investigation_id,
                "from_agent": p.from_agent,
                "target_agent": p.target_agent,
                "indicator_type": p.indicator_type,
                "indicator_value": p.indicator_value,
                "reason": p.reason,
                "validation_status": p.validation_status,
                "validation_reason": p.validation_reason,
                "created_at": p.created_at,
            }
            for p in proposals
        ],
    }


@router.post("/events/ingest")
def ingest_security_event(
    req: IngestEventRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    try:
        event = normalize_ingestion_event(
            event_type=req.event_type,
            payload=req.payload,
            organisation_id=current_user.organisation_id,
            source_id=req.source_id,
            source_type="manual_api_ingest",
            is_synthetic=req.is_synthetic,
            data_origin="MANUAL",
            timestamp=req.timestamp,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not req.auto_investigate:
        return {"status": "normalized", "event": event.model_dump()}

    supervisor = InvestigationSupervisor(db=db)
    return supervisor.run_investigation(event=event, title=req.title)


@router.post("/investigations")
def create_investigation(
    req: IngestEventRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return ingest_security_event(req=req, db=db, current_user=current_user)


@router.post("/investigations/{investigation_id}/events")
def append_investigation_event(
    investigation_id: str,
    req: IngestEventRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    inv = (
        db.query(InvestigationRecord)
        .filter(
            InvestigationRecord.investigation_id == investigation_id,
            InvestigationRecord.organisation_id == current_user.organisation_id,
        )
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    try:
        event = normalize_ingestion_event(
            event_type=req.event_type,
            payload=req.payload,
            organisation_id=current_user.organisation_id,
            source_id=req.source_id,
            source_type="manual_api_ingest",
            is_synthetic=req.is_synthetic,
            data_origin="MANUAL",
            timestamp=req.timestamp,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    event.investigation_id = investigation_id
    supervisor = InvestigationSupervisor(db=db)
    return supervisor.run_investigation(event=event, title=inv.title)


@router.post("/investigations/{investigation_id}/cancel")
def cancel_investigation(
    investigation_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    inv = (
        db.query(InvestigationRecord)
        .filter(
            InvestigationRecord.investigation_id == investigation_id,
            InvestigationRecord.organisation_id == current_user.organisation_id,
        )
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    pending = (
        db.query(AgentTaskRecord)
        .filter(
            AgentTaskRecord.investigation_id == investigation_id,
            AgentTaskRecord.organisation_id == current_user.organisation_id,
            AgentTaskRecord.status.in_(["pending", "running"]),
        )
        .all()
    )
    for t in pending:
        t.status = "cancelled"
        t.error_message = f"Cancelled by {current_user.email}"
    inv.status = "CLOSED"
    db.add(
        AuditEventRecord(
            audit_id=f"AUD-{__import__('uuid').uuid4().hex[:8].upper()}",
            organisation_id=current_user.organisation_id,
            investigation_id=investigation_id,
            incident_id=inv.incident_id,
            actor=current_user.email,
            event_type="investigation_cancelled",
            details=f"Cancelled {len(pending)} pending task(s) and closed investigation.",
        )
    )
    db.commit()
    return {"investigation_id": investigation_id, "status": inv.status, "cancelled_tasks": len(pending)}


@router.get("/investigations")
def list_investigations(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    rows = (
        db.query(InvestigationRecord)
        .filter(InvestigationRecord.organisation_id == current_user.organisation_id)
        .order_by(InvestigationRecord.created_at.desc())
        .limit(50)
        .all()
    )
    return [
        {
            "investigation_id": r.investigation_id,
            "incident_id": r.incident_id,
            "orchestration_id": r.orchestration_id,
            "title": r.title,
            "status": r.status,
            "analysis_verdict": r.analysis_verdict,
            "initial_event_type": r.initial_event_type,
            "summary": r.summary,
            "completion_checks": json.loads(r.completion_checks_json or "{}"),
            "created_at": r.created_at,
            "updated_at": r.updated_at,
        }
        for r in rows
    ]


@router.get("/investigations/metrics")
def get_collaboration_metrics(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Compute real multi-agent collaboration metrics strictly from persisted organisation records."""
    org_id = current_user.organisation_id
    invs = db.query(InvestigationRecord).filter(InvestigationRecord.organisation_id == org_id).all()
    tasks = db.query(AgentTaskRecord).filter(AgentTaskRecord.organisation_id == org_id).all()
    proposals = db.query(AgentTaskProposalRecord).filter(AgentTaskProposalRecord.organisation_id == org_id).all()
    ev_rows = db.query(EvidenceRecord).filter(EvidenceRecord.organisation_id == org_id).all()

    agents_by_inv: dict[str, set[str]] = {}
    for ev in ev_rows:
        if ev.investigation_id:
            agents_by_inv.setdefault(ev.investigation_id, set()).add(ev.agent_name)

    single_count = two_count = three_count = four_count = 0
    parallel_count = 0
    for inv in invs:
        n_agents = len(agents_by_inv.get(inv.investigation_id, set()))
        if n_agents == 1:
            single_count += 1
        elif n_agents == 2:
            two_count += 1
        elif n_agents == 3:
            three_count += 1
        elif n_agents >= 4:
            four_count += 1
        guardrails = json.loads(inv.guardrails_json or "{}")
        if (guardrails.get("parallel_waves") or 0) > 0:
            parallel_count += 1

    approved_props = sum(1 for p in proposals if p.validation_status == "approved")
    dedup_props = sum(1 for p in proposals if p.validation_status == "deduplicated")
    followup_tasks = [t for t in tasks if t.depth > 0]
    completed_tasks = [t for t in tasks if t.status == "completed"]
    failed_tasks = [t for t in tasks if t.status in ("failed", "timeout")]
    completed_followup = sum(1 for t in followup_tasks if t.status == "completed")
    failed_followup = sum(1 for t in followup_tasks if t.status in ("failed", "timeout"))
    durations = [t.duration_ms for t in completed_tasks if t.duration_ms is not None]

    total_inv = len(invs)
    total_props = len(proposals)
    total_followup = len(followup_tasks)

    return {
        "organisation_id": org_id,
        "total_investigations": total_inv,
        "single_agent_count": single_count,
        "two_agent_count": two_count,
        "three_agent_count": three_count,
        "four_agent_count": four_count,
        "parallel_investigations_count": parallel_count,
        "total_proposals": total_props,
        "approved_proposals": approved_props,
        "deduplicated_proposals": dedup_props,
        "total_tasks": len(tasks),
        "completed_tasks": len(completed_tasks),
        "failed_tasks": len(failed_tasks),
        "successful_delegation_rate": round(completed_followup / total_followup, 3) if total_followup else 0.0,
        "failed_delegation_rate": round(failed_followup / total_followup, 3) if total_followup else 0.0,
        "duplicate_task_rate": round(dedup_props / total_props, 3) if total_props else 0.0,
        "avg_tasks_per_investigation": round(len(tasks) / total_inv, 2) if total_inv else 0.0,
        "avg_task_execution_ms": round(sum(durations) / len(durations), 2) if durations else 0.0,
    }


@router.get("/investigations/{investigation_id}")
def get_investigation_detail(
    investigation_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    inv = (
        db.query(InvestigationRecord)
        .filter(
            InvestigationRecord.investigation_id == investigation_id,
            InvestigationRecord.organisation_id == current_user.organisation_id,
        )
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    tasks = (
        db.query(AgentTaskRecord)
        .filter(
            AgentTaskRecord.investigation_id == investigation_id,
            AgentTaskRecord.organisation_id == current_user.organisation_id,
        )
        .order_by(AgentTaskRecord.created_at.asc())
        .all()
    )
    proposals = (
        db.query(AgentTaskProposalRecord)
        .filter(
            AgentTaskProposalRecord.investigation_id == investigation_id,
            AgentTaskProposalRecord.organisation_id == current_user.organisation_id,
        )
        .order_by(AgentTaskProposalRecord.created_at.asc())
        .all()
    )
    messages = (
        db.query(AgentMessageRecord)
        .filter(
            AgentMessageRecord.investigation_id == investigation_id,
            AgentMessageRecord.organisation_id == current_user.organisation_id,
        )
        .order_by(AgentMessageRecord.timestamp.asc())
        .all()
    )
    evidence = (
        db.query(EvidenceRecord)
        .filter(
            EvidenceRecord.investigation_id == investigation_id,
            EvidenceRecord.organisation_id == current_user.organisation_id,
        )
        .order_by(EvidenceRecord.event_time.asc())
        .all()
    )
    audits = (
        db.query(AuditEventRecord)
        .filter(
            AuditEventRecord.investigation_id == investigation_id,
            AuditEventRecord.organisation_id == current_user.organisation_id,
        )
        .order_by(AuditEventRecord.timestamp.asc())
        .all()
    )
    graph = build_correlation_graph(db, incident_id=inv.incident_id, organisation_id=current_user.organisation_id)

    return {
        "investigation_id": inv.investigation_id,
        "incident_id": inv.incident_id,
        "orchestration_id": inv.orchestration_id,
        "title": inv.title,
        "status": inv.status,
        "analysis_verdict": inv.analysis_verdict,
        "initial_event_type": inv.initial_event_type,
        "summary": inv.summary,
        "indicators": json.loads(inv.indicators_json or "[]"),
        "missing_telemetry": json.loads(inv.missing_telemetry_json or "[]"),
        "conflicting_findings": json.loads(inv.conflicting_findings_json or "[]"),
        "completion_checks": json.loads(inv.completion_checks_json or "{}"),
        "guardrails": json.loads(inv.guardrails_json or "{}"),
        "tasks": [
            {
                "task_id": t.task_id,
                "proposal_id": t.proposal_id,
                "agent_name": t.agent_name,
                "task_type": t.task_type,
                "indicator_type": t.indicator_type,
                "indicator_value": t.indicator_value,
                "priority": t.priority,
                "depth": t.depth,
                "status": t.status,
                "result_finding_id": t.result_finding_id,
                "error_message": t.error_message,
                "attempts": t.attempts,
                "duration_ms": t.duration_ms,
                "created_at": t.created_at,
                "completed_at": t.completed_at,
            }
            for t in tasks
        ],
        "proposals": [
            {
                "proposal_id": p.proposal_id,
                "from_agent": p.from_agent,
                "target_agent": p.target_agent,
                "indicator_type": p.indicator_type,
                "indicator_value": p.indicator_value,
                "reason": p.reason,
                "priority": p.priority,
                "depth": p.depth,
                "validation_status": p.validation_status,
                "validation_reason": p.validation_reason,
                "created_at": p.created_at,
            }
            for p in proposals
        ],
        "messages": [
            {
                "message_id": m.message_id,
                "from_agent": m.from_agent,
                "to_agent": m.to_agent,
                "message_type": m.message_type,
                "task_id": m.task_id,
                "content": json.loads(m.content_json or "{}"),
                "timestamp": m.timestamp,
            }
            for m in messages
        ],
        "findings": [
            {
                "finding_id": e.finding_id,
                "evidence_id": e.evidence_id,
                "agent_name": e.agent_name,
                "severity": e.severity,
                "confidence": e.confidence,
                "title": e.title,
                "summary": e.summary,
                "analysis_status": e.analysis_status,
                "entities": json.loads(e.entities_json or "{}"),
                "event_time": e.event_time,
            }
            for e in evidence
        ],
        "graph": graph,
        "audit_events": [
            {
                "audit_id": a.audit_id,
                "actor": a.actor,
                "event_type": a.event_type,
                "details": a.details,
                "timestamp": a.timestamp,
            }
            for a in audits
        ],
        "created_at": inv.created_at,
        "updated_at": inv.updated_at,
    }
