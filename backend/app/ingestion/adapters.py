"""Modular Data Ingestion Adapters & Source Health Checks."""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from typing import Any

from app.core.config import settings
from app.schemas.soc import SecurityEvent, SecurityIndicator


def _parse_ts(raw_ts: Any) -> datetime:
    if isinstance(raw_ts, datetime):
        return raw_ts if raw_ts.tzinfo else raw_ts.replace(tzinfo=timezone.utc)
    if isinstance(raw_ts, str) and raw_ts.strip():
        try:
            dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def normalize_ingestion_event(
    event_type: str,
    payload: dict[str, Any],
    organisation_id: str,
    source_id: str = "SRC-INGEST",
    source_type: str = "api_adapter",
    is_synthetic: bool = False,
    data_origin: str = "MANUAL",
    timestamp: Any = None,
) -> SecurityEvent:
    """Validate and normalize any supported security telemetry into a SecurityEvent."""
    et = event_type.strip().lower()
    supported = {"email", "file", "network", "endpoint_log", "auth", "threat_intel"}
    if et not in supported:
        raise ValueError(f"Unsupported event_type '{event_type}'. Supported: {sorted(supported)}")

    indicators: list[SecurityIndicator] = []
    if et == "email":
        if payload.get("sender"):
            indicators.append(SecurityIndicator(indicator_type="email", value=str(payload["sender"])))
        if payload.get("recipient"):
            indicators.append(SecurityIndicator(indicator_type="user", value=str(payload["recipient"])))
    elif et == "file":
        if payload.get("filename"):
            indicators.append(SecurityIndicator(indicator_type="file", value=str(payload["filename"])))
    elif et in ("network", "threat_intel"):
        for ev in payload.get("events", []):
            if ev.get("domain"):
                indicators.append(SecurityIndicator(indicator_type="domain", value=str(ev["domain"])))
            if ev.get("dst_ip"):
                indicators.append(SecurityIndicator(indicator_type="ip", value=str(ev["dst_ip"])))
            if ev.get("src_ip"):
                indicators.append(SecurityIndicator(indicator_type="ip", value=str(ev["src_ip"])))
    elif et in ("endpoint_log", "auth"):
        for ev in payload.get("events", []):
            if ev.get("user"):
                indicators.append(SecurityIndicator(indicator_type="user", value=str(ev["user"])))
            if ev.get("device") or ev.get("hostname"):
                indicators.append(SecurityIndicator(indicator_type="device", value=str(ev.get("device") or ev.get("hostname"))))

    return SecurityEvent(
        event_id=f"EVT-{uuid.uuid4().hex[:8].upper()}",
        organisation_id=organisation_id,
        event_type="endpoint_log" if et == "auth" else ("network" if et == "threat_intel" else et),
        source_id=source_id,
        source_type=source_type,
        data_origin="SIMULATED" if is_synthetic else data_origin,
        timestamp=_parse_ts(timestamp),
        is_synthetic=is_synthetic,
        payload=payload,
        indicators=indicators,
        metadata={"original_event_type": et},
    )


def get_data_source_health() -> list[dict[str, Any]]:
    """Return honest operational status for all ingestion sources."""
    local_configured = bool(settings.local_data_organisation_id)
    imap_ready = bool(settings.imap_user and settings.imap_password)
    ollama_enabled = os.getenv("ERI_USE_OLLAMA", "false").lower() == "true"
    return [
        {
            "id": "drop_folder_watcher",
            "name": "Drop-Folder & Monitored Directory",
            "status": (
                "active"
                if settings.auto_collector_enabled and local_configured
                else "not_configured"
                if settings.auto_collector_enabled
                else "paused"
            ),
            "mode": "real_local",
            "details": (
                f"Watching {settings.monitored_folder_path} & collector_inbox/ every "
                f"{settings.auto_collector_interval_seconds}s for organisation "
                f"{settings.local_data_organisation_id}."
                if local_configured
                else "Set ERI_LOCAL_DATA_ORGANISATION_ID to explicitly assign local telemetry to one workspace."
            ),
        },
        {
            "id": "imap_mailbox",
            "name": "IMAP Live Email Poller",
            "status": "ready" if imap_ready and local_configured else "not_configured",
            "mode": "real_imap" if imap_ready else "unconfigured",
            "details": (
                "Configured and polling UNSEEN mail."
                if imap_ready and local_configured
                else "Set IMAP_USER/IMAP_PASSWORD and ERI_LOCAL_DATA_ORGANISATION_ID to enable."
            ),
        },
        {
            "id": "host_netstat",
            "name": "Host TCP Socket Snapshot (netstat)",
            "status": "active" if local_configured and settings.auto_collector_enabled else "not_configured",
            "mode": "real_local",
            "details": (
                "Point-in-time local-host ESTABLISHED TCP connection and DNS cache metadata; no packet payload."
                if local_configured
                else "Configure ERI_LOCAL_DATA_ORGANISATION_ID before host telemetry is collected."
            ),
        },
        {
            "id": "windows_event_log",
            "name": "Windows Event Log Collector",
            "status": (
                "active"
                if os.name == "nt" and local_configured and settings.auto_collector_enabled
                else "not_configured"
                if os.name == "nt"
                else "unsupported_os"
            ),
            "mode": "real_local",
            "details": "Selected Windows Security/Sysmon event IDs and removable-drive presence; channel permissions and Sysmon availability affect coverage.",
        },
        {
            "id": "endpoint_collector",
            "name": "Standalone Endpoint Collector",
            "status": (
                "configured"
                if settings.endpoint_collector_token and local_configured
                else "not_configured"
            ),
            "mode": "real_local_agent",
            "details": (
                "Requires the separately started endpoint collector and a tenant-scoped shared secret."
                if settings.endpoint_collector_token and local_configured
                else "Set ERI_ENDPOINT_COLLECTOR_TOKEN and ERI_LOCAL_DATA_ORGANISATION_ID, then configure the collector's local .env."
            ),
        },
        {
            "id": "threat_intel_feed",
            "name": "External Threat Intelligence Feed",
            "status": "not_configured",
            "mode": "unconfigured",
            "details": "No live threat-intelligence provider configured; IP reputation enrichment is unavailable.",
        },
        {
            "id": "local_llm_ollama",
            "name": "Local Ollama LLM (Network Tool Selection)",
            "status": "active" if ollama_enabled else "disabled",
            "mode": "optional_local_llm",
            "details": "Deterministic mode active (set ERI_USE_OLLAMA=true to enable)." if not ollama_enabled else "Ollama mode enabled.",
        },
    ]
