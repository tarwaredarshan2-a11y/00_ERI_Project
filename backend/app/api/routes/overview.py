"""Overview dashboard route — live KPIs, activity series, agent health, and recent incidents."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.database.session import get_db
from app.models.db_models import (
    AgentStatusRecord,
    EndpointDeviceRecord,
    EvidenceRecord,
    IncidentRecord,
    User,
)

router = APIRouter(prefix="/api/overview", tags=["overview"])


@router.get("")
def get_overview(
    window: str = Query("7d", pattern="^(24h|7d|30d)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    org_id = current_user.organisation_id
    open_statuses = {"new", "under_investigation", "awaiting_approval", "confirmed"}

    incidents = (
        db.query(IncidentRecord)
        .filter(IncidentRecord.organisation_id == org_id)
        .order_by(IncidentRecord.created_at.desc())
        .all()
    )
    open_incidents = [i for i in incidents if i.status in open_statuses]
    high_priority_open = sum(1 for i in open_incidents if i.severity in ("high", "critical"))

    critical_findings = (
        db.query(EvidenceRecord)
        .filter(
            EvidenceRecord.organisation_id == org_id,
            EvidenceRecord.severity.in_(["critical", "high"]),
        )
        .count()
    )

    agents = db.query(AgentStatusRecord).all()
    active_agents = sum(1 for a in agents if a.status in ("active", "processing", "idle"))

    devices = db.query(EndpointDeviceRecord).filter(EndpointDeviceRecord.organisation_id == org_id).all()
    online_devices = sum(1 for d in devices if d.status == "online")

    # Build activity series from actual DB timestamps + bucketed window
    now = datetime.now(timezone.utc)
    buckets = 12 if window == "24h" else (7 if window == "7d" else 15)
    step = timedelta(hours=2) if window == "24h" else (timedelta(days=1) if window == "7d" else timedelta(days=2))
    all_evidence = db.query(EvidenceRecord).filter(EvidenceRecord.organisation_id == org_id).all()

    activity_series: list[dict[str, Any]] = []
    for idx in range(buckets - 1, -1, -1):
        bucket_end = now - step * idx
        bucket_start = bucket_end - step
        inc_count = sum(
            1
            for i in incidents
            if bucket_start <= i.created_at.replace(tzinfo=timezone.utc) <= bucket_end
        )
        ev_count = sum(
            1
            for e in all_evidence
            if bucket_start <= e.observed_at.replace(tzinfo=timezone.utc) <= bucket_end
        )
        label = bucket_end.strftime("%H:%M") if window == "24h" else bucket_end.strftime("%d %b")
        activity_series.append({"label": label, "incidents": inc_count, "findings": ev_count})

    agent_health = [
        {
            "agent_name": a.agent_name,
            "display_name": a.display_name,
            "status": a.status,
            "last_heartbeat": a.last_heartbeat,
            "tasks_completed": a.tasks_completed,
            "failed_tasks": a.failed_tasks,
            "avg_processing_ms": a.avg_processing_ms,
        }
        for a in agents
    ]

    recent_incidents = [
        {
            "incident_id": i.incident_id,
            "title": i.title,
            "related_agents": json.loads(i.related_agents_json or "[]"),
            "severity": i.severity,
            "status": i.status,
            "created_at": i.created_at,
        }
        for i in incidents[:8]
    ]

    return {
        "kpis": {
            "open_incidents": len(open_incidents),
            "high_priority_open": high_priority_open,
            "critical_findings": critical_findings,
            "active_agents": active_agents,
            "total_agents": len(agents),
            "monitored_endpoints": len(devices),
            "online_endpoints": online_devices,
        },
        "activity_series": activity_series,
        "agent_health": agent_health,
        "recent_incidents": recent_incidents,
    }
