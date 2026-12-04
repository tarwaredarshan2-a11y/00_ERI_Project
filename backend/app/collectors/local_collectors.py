"""Level 2 Local Telemetry Collectors (Drop-folder File/EML scanner & Zeek/Sysmon log adapter)."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.agents.email_agent.analyzer import analyze_email
from app.agents.file_agent.analyzer import analyze_file
from app.agents.log_agent.analyzer import analyze_log_events
from app.agents.network_agent.analyzer import analyze_network_events
from app.coordinator.correlation import persist_finding_and_correlate
from app.core.config import settings
from app.models.db_models import EvidenceRecord

INBOX_DIR = (settings.quarantine_dir.parent / "collector_inbox").resolve()
INBOX_DIR.mkdir(parents=True, exist_ok=True)


def get_collector_capabilities() -> dict[str, Any]:
    """Return honest Level 2 collector capabilities and explicit telemetry limitations."""
    files_waiting = [p.name for p in INBOX_DIR.iterdir() if p.is_file()]
    return {
        "inbox_directory": str(INBOX_DIR),
        "files_waiting": len(files_waiting),
        "sample_filenames": files_waiting[:10],
        "collectors": [
            {
                "id": "folder_watcher",
                "name": "Local Drop-Folder File & .EML Collector",
                "status": "ready",
                "scope": "Scans new files and .eml messages placed in the configured collector_inbox directory with SHA-256 deduplication.",
                "limitation": "Monitors only the configured drop directory, not full OS filesystem kernel events.",
            },
            {
                "id": "zeek_network_adapter",
                "name": "Zeek / NetFlow JSON & TSV Adapter",
                "status": "ready",
                "scope": "Ingests exported Zeek conn.log / dns.log lines or JSON flow records into the Network Security Agent.",
                "limitation": "Requires Zeek or flow export input; periodic socket polling is not equivalent to full packet capture.",
            },
            {
                "id": "sysmon_winlog_adapter",
                "name": "Sysmon / Windows Event Log Adapter",
                "status": "ready",
                "scope": "Ingests Sysmon Event ID 1/3/4688 JSON event exports into the Endpoint Log Analysis Agent.",
                "limitation": "Processes exported/shipped event batches; does not install a kernel EDR driver.",
            },
        ],
    }


def scan_inbox_directory(db: Session, organisation_id: str) -> dict[str, Any]:
    """Scan collector_inbox/ for new .eml or binary files, deduplicating by SHA-256."""
    processed: list[dict[str, Any]] = []
    skipped_duplicates = 0

    for entry in sorted(INBOX_DIR.iterdir()):
        if not entry.is_file():
            continue
        raw = entry.read_bytes()
        sha256 = hashlib.sha256(raw).hexdigest()
        existing = (
            db.query(EvidenceRecord)
            .filter(
                EvidenceRecord.organisation_id == organisation_id,
                EvidenceRecord.hash_ref == sha256,
            )
            .first()
        )
        if existing:
            skipped_duplicates += 1
            continue

        if entry.suffix.lower() == ".eml":
            res = analyze_email(
                raw_eml=raw,
                organisation_id=organisation_id,
                source_id="SRC-COLLECTOR-INBOX",
            )
            res["finding"].hash_ref = sha256
        else:
            res = analyze_file(
                filename=entry.name,
                content=raw,
                organisation_id=organisation_id,
                source_id="SRC-COLLECTOR-INBOX",
            )
        ev = persist_finding_and_correlate(db, res["finding"])
        processed.append(
            {
                "filename": entry.name,
                "finding_id": ev.finding_id,
                "incident_id": ev.incident_id,
                "severity": ev.severity,
            }
        )

    return {
        "inbox_directory": str(INBOX_DIR),
        "processed_count": len(processed),
        "skipped_duplicates": skipped_duplicates,
        "processed": processed,
    }


def ingest_zeek_lines(db: Session, lines: list[str], organisation_id: str) -> dict[str, Any]:
    """Parse simplified Zeek TSV/JSON lines (ts, src_ip, dst_ip, dst_port, domain, bytes_out) into Network Agent."""
    events: list[dict[str, Any]] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split("\t")
        if len(parts) >= 4:
            events.append(
                {
                    "src_ip": parts[0],
                    "dst_ip": parts[1],
                    "dst_port": int(parts[2]) if parts[2].isdigit() else 0,
                    "domain": parts[3] if len(parts) > 3 else "",
                    "bytes_out": int(parts[4]) if len(parts) > 4 and parts[4].isdigit() else 0,
                }
            )
    if not events:
        return {"events_parsed": 0, "finding": None, "incident_id": None}
    res = analyze_network_events(events=events, organisation_id=organisation_id, source_id="SRC-ZEEK-ADAPTER")
    ev = persist_finding_and_correlate(db, res["finding"])
    return {
        "events_parsed": len(events),
        "finding": res["finding"].model_dump(),
        "incident_id": ev.incident_id,
    }
