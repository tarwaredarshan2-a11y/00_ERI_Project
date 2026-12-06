"""Integrations, users & devices, reports & analytics, and organisation settings routes."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.database.session import get_db
from app.models.db_models import (
    EndpointDeviceRecord,
    EvidenceRecord,
    IncidentRecord,
    IntegrationRecord,
    Organisation,
    User,
)

router = APIRouter(prefix="/api", tags=["administration"])


class SettingsUpdate(BaseModel):
    organisation_name: str | None = None
    domain: str | None = None
    retention_days: int | None = None
    require_human_approval: bool | None = None
    max_upload_size_mb: int | None = None
    notify_critical_email: bool | None = None


@router.get("/integrations")
def list_integrations(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    rows = (
        db.query(IntegrationRecord)
        .filter(IntegrationRecord.organisation_id == current_user.organisation_id)
        .all()
    )
    return [
        {
            "id": r.id,
            "name": r.name,
            "category": r.category,
            "status": r.status,
            "last_sync": r.last_sync,
            "permissions": json.loads(r.permissions_json or "[]"),
        }
        for r in rows
    ]


@router.post("/integrations/{integration_id}/toggle")
def toggle_integration(
    integration_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    row = (
        db.query(IntegrationRecord)
        .filter(
            IntegrationRecord.id == integration_id,
            IntegrationRecord.organisation_id == current_user.organisation_id,
        )
        .first()
    )
    if not row:
        raise HTTPException(status_code=404, detail="Integration not found")
    if current_user.role not in ("admin", "platform_owner"):
        raise HTTPException(status_code=403, detail="Administrator role required")
    raise HTTPException(
        status_code=409,
        detail="A status toggle does not connect a real provider. Configure the provider-specific OAuth or collector.",
    )


@router.get("/devices")
def list_devices_and_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    devices = (
        db.query(EndpointDeviceRecord)
        .filter(EndpointDeviceRecord.organisation_id == current_user.organisation_id)
        .all()
    )
    users = (
        db.query(User)
        .filter(User.organisation_id == current_user.organisation_id)
        .all()
    )
    return {
        "devices": [
            {
                "id": d.id,
                "hostname": d.hostname,
                "os": d.os,
                "ip_address": d.ip_address,
                "user_email": d.user_email,
                "status": d.status,
                "last_seen": d.last_seen,
            }
            for d in devices
        ],
        "users": [
            {
                "id": u.id,
                "email": u.email,
                "full_name": u.full_name,
                "role": u.role,
                "is_active": u.is_active,
            }
            for u in users
        ],
    }


@router.get("/reports")
def get_reports(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    org_id = current_user.organisation_id
    incidents = db.query(IncidentRecord).filter(IncidentRecord.organisation_id == org_id).all()
    evidence = db.query(EvidenceRecord).filter(EvidenceRecord.organisation_id == org_id).all()

    sev_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    status_counts: dict[str, int] = {}
    for i in incidents:
        sev_counts[i.severity] = sev_counts.get(i.severity, 0) + 1
        status_counts[i.status] = status_counts.get(i.status, 0) + 1

    agent_counts: dict[str, int] = {}
    for e in evidence:
        agent_counts[e.agent_name] = agent_counts.get(e.agent_name, 0) + 1

    return {
        "total_incidents": len(incidents),
        "total_findings": len(evidence),
        "severity_distribution": [{"name": k.capitalize(), "value": v} for k, v in sev_counts.items()],
        "status_distribution": [{"name": k.replace("_", " ").title(), "value": v} for k, v in status_counts.items()],
        "agent_findings": [{"agent": k, "findings": v} for k, v in agent_counts.items()],
    }


@router.get("/reports/export.csv")
def export_reports_csv(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    incidents = (
        db.query(IncidentRecord)
        .filter(IncidentRecord.organisation_id == current_user.organisation_id)
        .all()
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["incident_id", "title", "severity", "status", "affected_entity", "created_at"])
    for i in incidents:
        writer.writerow([i.incident_id, i.title, i.severity, i.status, i.affected_entity, i.created_at.isoformat()])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="eri-incidents.csv"'},
    )


@router.get("/settings")
def get_settings(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    org = db.query(Organisation).filter(Organisation.id == current_user.organisation_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organisation not found")
    cfg = json.loads(org.settings_json or "{}")
    return {
        "organisation_id": org.id,
        "organisation_name": org.name,
        "domain": org.domain,
        **cfg,
    }


@router.patch("/settings")
def update_settings(
    payload: SettingsUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    if current_user.role not in ("admin", "platform_owner"):
        raise HTTPException(status_code=403, detail="Administrator role required")
    org = db.query(Organisation).filter(Organisation.id == current_user.organisation_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organisation not found")
    if payload.organisation_name:
        org.name = payload.organisation_name
    if payload.domain:
        org.domain = payload.domain
    cfg = json.loads(org.settings_json or "{}")
    for key in ("retention_days", "require_human_approval", "max_upload_size_mb", "notify_critical_email"):
        val = getattr(payload, key)
        if val is not None:
            cfg[key] = val
    org.settings_json = json.dumps(cfg)
    db.commit()
    return get_settings(db, current_user)
