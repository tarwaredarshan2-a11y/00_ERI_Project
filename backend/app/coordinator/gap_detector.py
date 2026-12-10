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

AGENT_REQUIREMENTS = {
    "email_security": {
        "collector": "imap_email",
        "required_evidence": "Email headers, SPF/DKIM/DMARC authentication, sender domain, and URLs/attachments",
        "priority": "high",
        "suggested_investigation": "Inspect .eml message or poll IMAP/Gmail collector for the target mailbox",
    },
    "file_security": {
        "collector": "folder_watcher",
        "required_evidence": "File SHA-256 hash, magic-byte type verification, and static structural analysis",
        "priority": "high",
        "suggested_investigation": "Scan file or attachment bytes with File Security Agent",
    },
    "network_security": {
        "collector": "network_socket",
        "required_evidence": "Outbound flow/DNS telemetry, destination IP/domain reputation, and beaconing stats",
        "priority": "high",
        "suggested_investigation": "Query host socket telemetry or Zeek logs for destination IP/domain",
    },
    "log_analysis": {
        "collector": "windows_event_log",
        "required_evidence": "Endpoint process execution, parent-child lineage, and authentication events",
        "priority": "critical",
        "suggested_investigation": "Collect Windows Security/Sysmon or Linux auditd events for host/user",
    },
}

_FRESHNESS_SECONDS = 900  # 15 minutes


def _ensure_aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _determine_applicable_agents(
    inv: InvestigationRecord | None,
    evidence_rows: list[EvidenceRecord],
) -> set[str]:
    """Determine which specialist agents are genuinely required for this investigation."""
    applicable: set[str] = set()
    initial_type = (inv.initial_event_type or "").lower() if inv else ""

    if initial_type in {"email", "email_security"}:
        applicable.add("email_security")
    elif initial_type in {"file", "file_security"}:
        applicable.add("file_security")
    elif initial_type in {"network", "network_security"}:
        applicable.add("network_security")
    elif initial_type in {"log", "log_analysis", "endpoint"}:
        applicable.add("log_analysis")

    for ev in evidence_rows:
        applicable.add(ev.agent_name)
        ent_text = (ev.entities_json or "{}").lower()
        summary_text = (ev.summary or "").lower()
        sev = (ev.severity or "").lower()
        elevated = sev in {"medium", "high", "critical"}

        if ev.agent_name == "email_security":
            if "attachment" in ent_text or "attachment" in summary_text or ev.hash_ref:
                applicable.add("file_security")
            if "url" in ent_text or "domain" in ent_text or "http" in ent_text:
                applicable.add("network_security")
            if elevated or "executable" in ent_text or "macro" in ent_text:
                applicable.add("log_analysis")
        elif ev.agent_name == "file_security":
            if elevated or "device" in ent_text or "hostname" in ent_text:
                applicable.add("log_analysis")
            if "domain" in ent_text or "ip" in ent_text or "url" in ent_text:
                applicable.add("network_security")
        elif ev.agent_name == "network_security":
            if elevated or "device" in ent_text or "hostname" in ent_text:
                applicable.add("log_analysis")

    if not applicable:
        applicable.update({"email_security", "file_security", "network_security", "log_analysis"})
    return applicable


def _resolve_collector_status(
    collector_name: str,
    collector: CollectorHealthRecord | None,
    simulated_collector_states: dict[str, dict[str, Any]] | None,
) -> tuple[bool, str, str]:
    """Return (available, availability_label, reason_code) without mutating DB."""
    if simulated_collector_states and collector_name in simulated_collector_states:
        sim = simulated_collector_states[collector_name]
        is_running = bool(sim.get("is_running", sim.get("running", False)))
        health = str(sim.get("health", sim.get("health_state", "offline"))).lower()
        if not is_running or health in {"offline", "error", "disabled", "stopped"}:
            return False, health, str(sim.get("reason_code") or "COLLECTOR_OFFLINE")
        if health in {"degraded", "delayed"}:
            return False, health, str(sim.get("reason_code") or "COLLECTION_DELAYED")
        return True, "available", "EVENT_NOT_SUPPORTED"

    if not collector:
        return False, "offline", "SOURCE_NOT_CONNECTED"

    health = (collector.health_state or "unknown").lower()
    if not collector.running or health in {"offline", "disabled", "error", "stopped"}:
        return False, health, "COLLECTOR_OFFLINE"

    now = datetime.now(timezone.utc)
    last_hb = _ensure_aware(collector.last_heartbeat)
    last_ok = _ensure_aware(collector.last_success)
    if last_hb and (now - last_hb).total_seconds() > _FRESHNESS_SECONDS:
        return False, "stale_heartbeat", "COLLECTION_DELAYED"
    if last_ok and (now - last_ok).total_seconds() > _FRESHNESS_SECONDS:
        return False, "stale_collection", "COLLECTION_DELAYED"
    if not last_ok and health != "online":
        return False, health, "COLLECTION_DELAYED"

    return True, "available", "EVENT_NOT_SUPPORTED"


def detect_evidence_gaps(
    db: Session,
    investigation_id: str,
    organisation_id: str,
    simulated_collector_states: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Identify context-aware missing evidence per investigation and distinguish unavailable vs absent."""
    inv = (
        db.query(InvestigationRecord)
        .filter(
            InvestigationRecord.investigation_id == investigation_id,
            InvestigationRecord.organisation_id == organisation_id,
        )
        .first()
    )
    evidence_rows = (
        db.query(EvidenceRecord)
        .filter(
            EvidenceRecord.investigation_id == investigation_id,
            EvidenceRecord.organisation_id == organisation_id,
        )
        .all()
    )
    covered_agents = {
        e.agent_name
        for e in evidence_rows
        if (e.analysis_status or "").lower() == "completed"
        and bool((e.source_id or "").strip() and (e.method or "").strip())
    }
    partial_agents = {e.agent_name for e in evidence_rows} - covered_agents
    applicable_agents = _determine_applicable_agents(inv, evidence_rows)

    collectors = {
        c.name: c
        for c in db.query(CollectorHealthRecord)
        .filter(CollectorHealthRecord.organisation_id == organisation_id)
        .all()
    }

    db.query(EvidenceGapRecord).filter(
        EvidenceGapRecord.investigation_id == investigation_id,
        EvidenceGapRecord.organisation_id == organisation_id,
    ).delete()

    results: list[dict[str, Any]] = []
    now = datetime.now(timezone.utc)

    for agent_name, spec in AGENT_REQUIREMENTS.items():
        collector_name = spec["collector"]
        collector = collectors.get(collector_name)
        available, availability_label, unavailable_reason = _resolve_collector_status(
            collector_name, collector, simulated_collector_states
        )

        if agent_name in covered_agents:
            resolution_status = "resolved"
            reason_code = "RESOLVED"
            priority = "low"
        elif agent_name in partial_agents:
            resolution_status = "open"
            reason_code = unavailable_reason if not available else "COLLECTION_DELAYED"
            priority = spec["priority"]
        elif agent_name not in applicable_agents:
            resolution_status = "not_applicable"
            reason_code = "SOURCE_NOT_APPLICABLE"
            priority = "low"
        elif not available:
            resolution_status = "open"
            reason_code = unavailable_reason
            priority = spec["priority"]
        else:
            resolution_status = "open"
            reason_code = "EVENT_NOT_SUPPORTED"
            priority = spec["priority"]

        gap_id = f"GAP-{uuid.uuid4().hex[:8].upper()}"
        record = EvidenceGapRecord(
            gap_id=gap_id,
            organisation_id=organisation_id,
            investigation_id=investigation_id,
            required_evidence=spec["required_evidence"],
            responsible_agent=agent_name,
            source_availability=availability_label,
            reason_code=reason_code,
            priority=priority,
            resolution_status=resolution_status,
            related_hypothesis_id=None,
            explanation=spec["suggested_investigation"],
            created_at=now,
            updated_at=now,
        )
        db.add(record)
        results.append(
            {
                "gap_id": gap_id,
                "required_evidence": spec["required_evidence"],
                "responsible_agent": agent_name,
                "source_available": available,
                "source_availability": availability_label,
                "reason_code": reason_code,
                "priority": priority,
                "resolution_status": resolution_status,
                "related_hypothesis": "H1: Multi-stage phishing/payload execution",
                "suggested_investigation": spec["suggested_investigation"],
                "explanation": spec["suggested_investigation"],
            }
        )

    if inv:
        try:
            existing_missing = json.loads(inv.missing_telemetry_json or "[]")
            if not isinstance(existing_missing, list):
                existing_missing = []
        except Exception:
            existing_missing = []
        missing_names = [
            g["responsible_agent"] for g in results if g["resolution_status"] == "open"
        ]
        merged_missing = list(existing_missing)
        for name in missing_names:
            if name not in merged_missing:
                merged_missing.append(name)
        inv.missing_telemetry_json = json.dumps(merged_missing)
        inv.updated_at = now

    db.commit()
    return results
