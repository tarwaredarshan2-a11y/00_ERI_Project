"""Evidence explorer and correlation graph routes."""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.coordinator.correlation import build_correlation_graph
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.db_models import EvidenceRecord, User

router = APIRouter(prefix="/api", tags=["evidence"])


@router.get("/evidence")
def list_evidence(
    agent_name: str | None = Query(None),
    incident_id: str | None = Query(None),
    severity: str | None = Query(None),
    data_origin: str | None = Query(None, pattern="^(LIVE|MANUAL|RECORDED|SIMULATED)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    query = db.query(EvidenceRecord).filter(
        EvidenceRecord.organisation_id == current_user.organisation_id
    )
    if agent_name:
        query = query.filter(EvidenceRecord.agent_name == agent_name)
    if incident_id:
        query = query.filter(EvidenceRecord.incident_id == incident_id)
    if severity:
        query = query.filter(EvidenceRecord.severity == severity)
    if data_origin:
        query = query.filter(EvidenceRecord.data_origin == data_origin)

    rows = query.order_by(EvidenceRecord.observed_at.desc()).limit(200).all()
    return [
        {
            "evidence_id": r.evidence_id,
            "finding_id": r.finding_id,
            "agent_name": r.agent_name,
            "source_id": r.source_id,
            "data_origin": r.data_origin,
            "finding_type": r.finding_type,
            "severity": r.severity,
            "confidence": r.confidence,
            "confidence_method": r.confidence_method,
            "event_time": r.event_time,
            "observed_at": r.observed_at,
            "title": r.title,
            "summary": r.summary,
            "raw_excerpt": r.raw_excerpt,
            "entities": json.loads(r.entities_json or "{}"),
            "limitations": json.loads(r.limitations_json or "[]"),
            "method": r.method,
            "hash_ref": r.hash_ref,
            "incident_id": r.incident_id,
        }
        for r in rows
    ]


@router.get("/correlation-graph")
def get_correlation_graph(
    incident_id: str | None = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return build_correlation_graph(
        db,
        incident_id=incident_id,
        organisation_id=current_user.organisation_id,
    )
