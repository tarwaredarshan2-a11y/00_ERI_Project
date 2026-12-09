"""Module 3: Structured Evidence Gap Detector.

Identifies missing evidence per investigation, checks CollectorHealthRecord,
and distinguishes unavailable telemetry (COLLECTOR_OFFLINE, PERMISSION_DENIED,
SOURCE_NOT_CONNECTED) from genuinely absent observations.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.db_models import (
    CollectorHealthRecord,
    EvidenceGapRecord,
    EvidenceRecord,
    InvestigationRecord,
)

AGENT_TO_COLLECTOR = {
    "email_security": "imap_email_poller",
    "file_security": "folder_watcher",
    "network_security": "host_network_snapshot",
    "log_analysis": "windows_event_collector",
}

AGENT_REQUIREMENTS = {
    "email_security": ("Email delivery & header provenance", "medium"),
    "file_security": ("Static file/attachment inspection", "high"),
    "network_security": ("Outbound DNS/connection telemetry", "high"),
    "log_analysis": ("Endpoint process execution & auth logs", "high"),
}


def detect_evidence_gaps(
    db: Session,
    investigation_id: str,
    organisation_id: str,
) -> list[dict[str, Any]]:
    """Detect and persist structured evidence gaps for an investigation."""
    ev_rows = (
        db.query(EvidenceRecord)
        .filter(
            EvidenceRecord.investigation_id == investigation_id,
            EvidenceRecord.organisation_id == organisation_id,
        )
        .all()
    )
    inv = (
        db.query(InvestigationRecord)
        .filter(
            InvestigationRecord.investigation_id == investigation_id,
            InvestigationRecord.organisation_id == organisation_id,
        )
        .first()
    )
    collectors = {
        c.collector_id.split(":")[-1]: c
        for c in db.query(CollectorHealthRecord)
        .filter(CollectorHealthRecord.organisation_id == organisation_id)
        .all()
    }

    observed_agents = {e.agent_name for e in ev_rows}
    missing_hints = json.loads(inv.missing_telemetry_json or "[]") if inv else []

    db.query(EvidenceGapRecord).filter(
        EvidenceGapRecord.investigation_id == investigation_id,
        EvidenceGapRecord.organisation_id == organisation_id,
    ).delete()

    gaps: list[dict[str, Any]] = []
    for agent_name, (req_ev, prio) in AGENT_REQUIREMENTS.items():
        cid = AGENT_TO_COLLECTOR[agent_name]
        col = collectors.get(cid)

        if agent_name in observed_agents:
            status = "resolved"
            reason_code = "SOURCE_NOT_APPLICABLE"
            avail = "available"
            explanation = f"{agent_name} already contributed evidence to this investigation."
        else:
            if col is not None:
                if col.permission_status in ("limited_non_admin", "denied"):
                    avail = "permission_denied"
                    reason_code = "PERMISSION_DENIED"
                    status = "unavailable"
                    explanation = f"Collector '{col.name}' lacks elevated OS permissions ({col.permission_status})."
                elif not col.configured:
                    avail = "not_connected"
                    reason_code = "SOURCE_NOT_CONNECTED"
                    status = "unavailable"
                    explanation = f"Collector '{col.name}' is not configured for this workspace."
                elif not col.running or col.health_state in ("stopped", "offline", "collection_error"):
                    avail = "offline"
                    reason_code = "COLLECTOR_OFFLINE"
                    status = "unavailable"
                    explanation = f"Collector '{col.name}' is currently {col.health_state}."
                else:
                    avail = "available"
                    reason_code = "COLLECTION_DELAYED"
                    status = "unresolved"
                    explanation = f"Collector '{col.name}' is available, but no {agent_name} observation has been linked yet."
            else:
                avail = "available"
                reason_code = "COLLECTION_DELAYED"
                status = "unresolved"
                explanation = f"No {agent_name} finding observed yet; targeted follow-up may resolve this gap."

        if any(agent_name.split("_")[0] in str(h).lower() for h in missing_hints) and status == "resolved":
            status = "unresolved"
            reason_code = "COLLECTION_DELAYED"

        gid = f"GAP-{uuid.uuid4().hex[:8].upper()}"
        row = EvidenceGapRecord(
            gap_id=gid,
            organisation_id=organisation_id,
            investigation_id=investigation_id,
            required_evidence=req_ev,
            responsible_agent=agent_name,
            source_availability=avail,
            reason_code=reason_code,
            priority=prio,
            resolution_status=status,
            explanation=explanation,
            updated_at=datetime.now(timezone.utc),
        )
        db.add(row)
        gaps.append(
            {
                "gap_id": gid,
                "investigation_id": investigation_id,
                "required_evidence": req_ev,
                "responsible_agent": agent_name,
                "source_availability": avail,
                "reason_code": reason_code,
                "priority": prio,
                "resolution_status": status,
                "explanation": explanation,
            }
        )

    db.commit()
    return gaps
