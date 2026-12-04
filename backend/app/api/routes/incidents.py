"""Incident management, detail investigation, status updates, and export routes."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from app.coordinator.correlation import explain_incident_correlations
from app.coordinator.risk import calculate_incident_risk
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.db_models import EvidenceRecord, IncidentRecord, User
from app.schemas.finding import FindingSchema
from app.schemas.incident import (
    CorrelationExplanation,
    IncidentDetailOut,
    IncidentSummaryOut,
    IncidentUpdateRequest,
    TimelineEvent,
)

router = APIRouter(prefix="/api/incidents", tags=["incidents"])


def _to_finding(ev: EvidenceRecord) -> FindingSchema:
    return FindingSchema(
        finding_id=ev.finding_id,
        evidence_id=ev.evidence_id,
        agent_name=ev.agent_name,
        organisation_id=ev.organisation_id,
        source_id=ev.source_id,
        finding_type=ev.finding_type,
        severity=ev.severity,
        confidence=ev.confidence,
        confidence_method=ev.confidence_method,
        event_time=ev.event_time,
        observed_at=ev.observed_at,
        title=ev.title,
        summary=ev.summary,
        raw_excerpt=ev.raw_excerpt,
        entities=json.loads(ev.entities_json or "{}"),
        limitations=json.loads(ev.limitations_json or "[]"),
        method=ev.method,
        hash_ref=ev.hash_ref,
        incident_id=ev.incident_id,
        schema_version=ev.schema_version,
    )


def _to_summary(i: IncidentRecord, ev_rows: list[EvidenceRecord] | None = None) -> IncidentSummaryOut:
    risk = calculate_incident_risk(ev_rows or [], explicit_confidence=i.confidence)
    return IncidentSummaryOut(
        incident_id=i.incident_id,
        organisation_id=i.organisation_id,
        title=i.title,
        category=i.category,
        severity=i.severity,
        confidence=i.confidence,
        confidence_method=i.confidence_method,
        risk_score=risk["risk_score"],
        risk_level=risk["risk_level"],
        risk_breakdown=risk["risk_breakdown"],
        status=i.status,
        affected_entity=i.affected_entity,
        assigned_analyst=i.assigned_analyst,
        related_agents=json.loads(i.related_agents_json or "[]"),
        created_at=i.created_at,
        updated_at=i.updated_at,
    )


@router.get("", response_model=list[IncidentSummaryOut])
def list_incidents(
    q: str | None = Query(None),
    severity: str | None = Query(None),
    status: str | None = Query(None),
    agent: str | None = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[IncidentSummaryOut]:
    rows = (
        db.query(IncidentRecord)
        .filter(IncidentRecord.organisation_id == current_user.organisation_id)
        .order_by(IncidentRecord.created_at.desc())
        .all()
    )
    out: list[IncidentSummaryOut] = []
    for row in rows:
        if severity and row.severity != severity:
            continue
        if status and row.status != status:
            continue
        agents = json.loads(row.related_agents_json or "[]")
        if agent and agent not in agents:
            continue
        if q:
            needle = q.lower()
            if (
                needle not in row.incident_id.lower()
                and needle not in row.title.lower()
                and needle not in row.affected_entity.lower()
            ):
                continue
        out.append(_to_summary(row))
    return out


@router.get("/{incident_id}", response_model=IncidentDetailOut)
def get_incident_detail(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IncidentDetailOut:
    row = (
        db.query(IncidentRecord)
        .filter(
            IncidentRecord.incident_id == incident_id,
            IncidentRecord.organisation_id == current_user.organisation_id,
        )
        .first()
    )
    if not row:
        raise HTTPException(status_code=404, detail="Incident not found")

    ev_rows = (
        db.query(EvidenceRecord)
        .filter(EvidenceRecord.incident_id == incident_id)
        .order_by(EvidenceRecord.event_time.asc())
        .all()
    )
    findings = [_to_finding(e) for e in ev_rows]

    timeline = [
        TimelineEvent(
            event_time=f.event_time,
            title=f.title,
            agent_name=f.agent_name,
            evidence_id=f.evidence_id,
            finding_id=f.finding_id,
            subtitle=f.summary,
            severity=f.severity,
        )
        for f in findings
    ]

    aggregated_entities: dict[str, list[Any]] = {
        "users": [],
        "files": [],
        "domains": [],
        "ips": [],
        "devices": [],
    }
    for f in findings:
        for src_key, dst_key in (
            ("user", "users"),
            ("sender", "users"),
            ("file", "files"),
            ("domain", "domains"),
            ("ip", "ips"),
            ("device", "devices"),
        ):
            val = f.entities.get(src_key)
            if val and val not in aggregated_entities[dst_key]:
                aggregated_entities[dst_key].append(val)

    explanations = [CorrelationExplanation(**item) for item in explain_incident_correlations(ev_rows)]

    return IncidentDetailOut(
        **_to_summary(row, ev_rows).model_dump(),
        summary_what=row.summary_what,
        summary_why=row.summary_why,
        summary_assets=row.summary_assets,
        summary_confirmed=row.summary_confirmed,
        summary_uncertain=row.summary_uncertain,
        timeline=timeline,
        evidence=findings,
        correlation_explanations=explanations,
        recommended_actions=json.loads(row.recommended_actions_json or "[]"),
        audit_history=json.loads(row.audit_history_json or "[]"),
        entities=aggregated_entities,
    )


@router.patch("/{incident_id}", response_model=IncidentDetailOut)
def update_incident(
    incident_id: str,
    payload: IncidentUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IncidentDetailOut:
    row = (
        db.query(IncidentRecord)
        .filter(
            IncidentRecord.incident_id == incident_id,
            IncidentRecord.organisation_id == current_user.organisation_id,
        )
        .first()
    )
    if not row:
        raise HTTPException(status_code=404, detail="Incident not found")

    history = json.loads(row.audit_history_json or "[]")
    now = datetime.now(timezone.utc)

    if payload.status:
        old = row.status
        row.status = payload.status
        history.append(
            {
                "timestamp": now.isoformat(),
                "actor": current_user.full_name,
                "action": "status_changed",
                "details": f"Status updated from {old} to {payload.status}",
            }
        )

    if payload.assigned_analyst is not None:
        row.assigned_analyst = payload.assigned_analyst or None
        history.append(
            {
                "timestamp": now.isoformat(),
                "actor": current_user.full_name,
                "action": "analyst_assigned",
                "details": f"Assigned to {row.assigned_analyst or 'Unassigned'}",
            }
        )

    if payload.action_id and payload.action_status:
        actions = json.loads(row.recommended_actions_json or "[]")
        for act in actions:
            if act.get("id") == payload.action_id:
                act["execution_status"] = payload.action_status
                history.append(
                    {
                        "timestamp": now.isoformat(),
                        "actor": current_user.full_name,
                        "action": "response_action_updated",
                        "details": f"Action '{act.get('title')}' marked {payload.action_status}",
                    }
                )
        row.recommended_actions_json = json.dumps(actions)

    row.audit_history_json = json.dumps(history)
    row.updated_at = now
    db.commit()
    return get_incident_detail(incident_id, db, current_user)


@router.get("/{incident_id}/export")
def export_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    detail = get_incident_detail(incident_id, db, current_user)
    lines = [
        f"# ERI Incident Investigation Report — {detail.incident_id}",
        f"**Title:** {detail.title}",
        f"**Severity:** {detail.severity.upper()} | **Status:** {detail.status} | **Confidence:** {detail.confidence}% ({detail.confidence_method})",
        f"**Affected Entity:** {detail.affected_entity}",
        "",
        "## Investigation Summary",
        f"- **What happened:** {detail.summary_what}",
        f"- **Why suspicious:** {detail.summary_why}",
        f"- **Confirmed:** {detail.summary_confirmed}",
        f"- **Uncertain / Limitations:** {detail.summary_uncertain}",
        "",
        "## Evidence Chain",
    ]
    for f in detail.evidence:
        lines.append(f"- [{f.finding_id}] ({f.agent_name}) {f.title} — {f.summary}")
    return Response(
        content="\n".join(lines),
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{incident_id}-report.md"'},
    )
