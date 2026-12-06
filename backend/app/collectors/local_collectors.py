"""Level 2 Autonomous Telemetry Collectors:
1. IMAP Live Email Poller (fetches unread emails without manual upload)
2. Drop-Folder File & .EML Watcher (SHA-256 deduplicated)
3. Host Network Socket Snapshot (netstat active TCP connections)
4. Windows Event Log Collector (Get-WinEvent recent entries)
5. Zeek TSV Adapter
"""
from __future__ import annotations

import hashlib
import imaplib
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.agents.email_agent.analyzer import analyze_email
from app.agents.file_agent.analyzer import analyze_file
from app.agents.log_agent.analyzer import analyze_log_events
from app.agents.network_agent.analyzer import analyze_network_events
from app.coordinator.correlation import persist_finding_and_correlate
from app.coordinator.orchestrator import orchestrate_email_investigation
from app.core.config import settings
from app.models.db_models import EvidenceRecord

INBOX_DIR = (settings.quarantine_dir.parent / "collector_inbox").resolve()
INBOX_DIR.mkdir(parents=True, exist_ok=True)
MONITORED_DIR = settings.monitored_folder_path
PARTIAL_EXTS = {".tmp", ".crdownload", ".part", ".partial"}

LAST_RUN_SUMMARY: dict[str, Any] = {
    "last_run_at": None,
    "auto_collector_enabled": settings.auto_collector_enabled,
    "interval_seconds": settings.auto_collector_interval_seconds,
    "results": {},
}

TCP_LINE_RE = re.compile(r"^\s*TCP\s+(\S+):(\d+)\s+(\S+):(\d+)\s+ESTABLISHED", re.IGNORECASE)


def get_collector_capabilities() -> dict[str, Any]:
    """Return Level 2 collector statuses, last run telemetry, and honest limitations."""
    files_waiting = [p.name for p in INBOX_DIR.iterdir() if p.is_file()]
    imap_ready = bool(settings.imap_user and settings.imap_password)
    return {
        "inbox_directory": str(INBOX_DIR),
        "files_waiting": len(files_waiting),
        "sample_filenames": files_waiting[:10],
        "auto_collector_enabled": settings.auto_collector_enabled,
        "interval_seconds": settings.auto_collector_interval_seconds,
        "last_run_at": LAST_RUN_SUMMARY["last_run_at"],
        "last_results": LAST_RUN_SUMMARY["results"],
        "collectors": [
            {
                "id": "imap_email_poller",
                "name": "IMAP Live Email Poller",
                "status": "ready" if imap_ready else "not_configured",
                "scope": "Polls configured IMAP mailbox (UNSEEN messages) and runs Email -> Coordinator -> Network/Log automatically.",
                "limitation": "Requires IMAP_USER and IMAP_PASSWORD (App Password) in .env; does not intercept mail without mailbox credentials.",
            },
            {
                "id": "folder_watcher",
                "name": "Auto Drop-Folder File & .EML Collector",
                "status": "active",
                "scope": "Automatically scans new files and .eml messages in collector_inbox/ every cycle with SHA-256 deduplication.",
                "limitation": "Monitors configured collector_inbox/ directory, not full OS kernel filesystem events.",
            },
            {
                "id": "host_network_snapshot",
                "name": "Host Network Socket Snapshot (netstat)",
                "status": "active",
                "scope": "Captures active ESTABLISHED external TCP sockets on the host and checks ports/IPs via Network Agent.",
                "limitation": "Point-in-time socket snapshot, not full packet capture (use Zeek/PCAP for deep network telemetry).",
            },
            {
                "id": "windows_event_collector",
                "name": "Windows Event Log Collector",
                "status": "active" if os.name == "nt" else "unsupported_os",
                "scope": "Collects recent Windows Event Log entries accessible to the current user and feeds Log Agent.",
                "limitation": "Security/Sysmon logs may require Administrator privileges; non-elevated runs fall back to Application logs.",
            },
        ],
    }


def poll_imap_inbox(db: Session, organisation_id: str, limit: int = 5) -> dict[str, Any]:
    """Poll configured IMAP mailbox for UNSEEN messages and run bounded orchestration."""
    if not (settings.imap_user and settings.imap_password):
        return {"status": "not_configured", "processed_count": 0, "reason": "IMAP_USER/IMAP_PASSWORD not set in .env"}

    processed: list[dict[str, Any]] = []
    skipped = 0
    try:
        with imaplib.IMAP4_SSL(settings.imap_host, settings.imap_port, timeout=10) as client:
            client.login(settings.imap_user, settings.imap_password)
            client.select(settings.imap_folder)
            typ, data = client.search(None, "UNSEEN")
            if typ != "OK" or not data or not data[0]:
                return {"status": "ok", "processed_count": 0, "skipped_duplicates": 0}
            msg_ids = data[0].split()[-limit:]
            for mid in msg_ids:
                ftyp, msg_data = client.fetch(mid, "(RFC822)")
                if ftyp != "OK" or not msg_data or not isinstance(msg_data[0], tuple):
                    continue
                raw_eml = msg_data[0][1]
                sha256 = hashlib.sha256(raw_eml).hexdigest()
                exists = (
                    db.query(EvidenceRecord)
                    .filter(EvidenceRecord.organisation_id == organisation_id, EvidenceRecord.hash_ref == sha256)
                    .first()
                )
                if exists:
                    skipped += 1
                    continue
                orch = orchestrate_email_investigation(
                    db=db,
                    organisation_id=organisation_id,
                    raw_eml=raw_eml,
                )
                processed.append(
                    {
                        "finding_id": orch["primary_finding"]["finding_id"],
                        "incident_id": orch["incident_id"],
                        "orchestration_id": orch["orchestration_id"],
                    }
                )
        return {"status": "ok", "processed_count": len(processed), "skipped_duplicates": skipped, "processed": processed}
    except Exception as exc:
        return {"status": "error", "processed_count": len(processed), "error": str(exc)}


def _is_file_stable(path: Path) -> bool:
    """Return True if file is not a partial download and its size is stable across 150ms."""
    if path.suffix.lower() in PARTIAL_EXTS:
        return False
    try:
        size1 = path.stat().st_size
        time.sleep(0.15)
        size2 = path.stat().st_size
        return size1 == size2 and size1 > 0
    except Exception:
        return False


def scan_inbox_directory(db: Session, organisation_id: str) -> dict[str, Any]:
    """Scan collector_inbox/ and ERI-Monitored/ for finished files/.eml, deduplicating by SHA-256."""
    processed: list[dict[str, Any]] = []
    skipped_duplicates = 0
    watch_dirs = [INBOX_DIR] if INBOX_DIR == MONITORED_DIR else [INBOX_DIR, MONITORED_DIR]

    for folder in watch_dirs:
        if not folder.exists():
            continue
        for entry in sorted(folder.iterdir()):
            if not entry.is_file() or not _is_file_stable(entry):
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
                orch = orchestrate_email_investigation(
                    db=db,
                    organisation_id=organisation_id,
                    raw_eml=raw,
                )
                processed.append(
                    {
                        "filename": entry.name,
                        "finding_id": orch["primary_finding"]["finding_id"],
                        "incident_id": orch["incident_id"],
                        "severity": orch["primary_finding"]["severity"],
                        "attachments_scanned": len(orch["followup_findings"]),
                    }
                )
            else:
                res = analyze_file(
                    filename=entry.name,
                    content=raw,
                    organisation_id=organisation_id,
                    source_id=f"SRC-WATCHER-{folder.name}",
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
        "status": "ok",
        "inbox_directory": str(INBOX_DIR),
        "monitored_directory": str(MONITORED_DIR),
        "processed_count": len(processed),
        "skipped_duplicates": skipped_duplicates,
        "processed": processed,
    }


def collect_host_network_snapshot(db: Session, organisation_id: str) -> dict[str, Any]:
    """Capture active ESTABLISHED external TCP connections via netstat and analyse with Network Agent."""
    try:
        proc = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        events: list[dict[str, Any]] = []
        seen_pairs: set[tuple[str, int]] = set()
        for line in proc.stdout.splitlines():
            m = TCP_LINE_RE.match(line)
            if not m:
                continue
            src_ip, _, dst_ip, dst_port_str = m.groups()
            if dst_ip in ("127.0.0.1", "::1", "0.0.0.0", "[::1]") or dst_ip.startswith("127."):
                continue
            dst_port = int(dst_port_str)
            if (dst_ip, dst_port) in seen_pairs:
                continue
            seen_pairs.add((dst_ip, dst_port))
            events.append(
                {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": "TCP",
                    "bytes_out": 0,
                }
            )
        if not events:
            return {"status": "ok", "events_observed": 0, "skipped_duplicate": False}

        snap_hash = hashlib.sha256(
            json.dumps(sorted((e["dst_ip"], e["dst_port"]) for e in events[:20])).encode("utf-8")
        ).hexdigest()
        existing = (
            db.query(EvidenceRecord)
            .filter(EvidenceRecord.organisation_id == organisation_id, EvidenceRecord.hash_ref == snap_hash)
            .first()
        )
        if existing:
            return {"status": "ok", "events_observed": len(events), "skipped_duplicate": True}

        res = analyze_network_events(
            events=events[:20],
            organisation_id=organisation_id,
            source_id="SRC-HOST-NETSTAT",
        )
        res["finding"].hash_ref = snap_hash
        ev = persist_finding_and_correlate(db, res["finding"])
        return {
            "status": "ok",
            "events_observed": len(events[:20]),
            "finding_id": ev.finding_id,
            "severity": ev.severity,
        }
    except Exception as exc:
        return {"status": "error", "error": str(exc)}


def collect_windows_security_logs(db: Session, organisation_id: str) -> dict[str, Any]:
    """Read recent Windows Event Log entries accessible to current user and analyse with Log Agent."""
    if os.name != "nt":
        return {"status": "unsupported_os", "events_observed": 0}
    try:
        ps_cmd = (
            "Get-WinEvent -LogName Application -MaxEvents 5 | "
            "Select-Object RecordId, Id, TimeCreated, ProviderName, Message | ConvertTo-Json -Compress"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        raw_out = (proc.stdout or "").strip()
        if not raw_out:
            return {"status": "permission_limited", "events_observed": 0}

        parsed = json.loads(raw_out)
        items = parsed if isinstance(parsed, list) else [parsed]
        events = [
            {
                "event_type": f"win_event_{it.get('Id', 0)}",
                "device": os.environ.get("COMPUTERNAME", "LOCAL-HOST"),
                "user": os.environ.get("USERNAME", "local_user"),
                "process": str(it.get("ProviderName", "windows")),
                "message": str(it.get("Message", ""))[:300],
            }
            for it in items
        ]
        batch_hash = hashlib.sha256(
            json.dumps([it.get("RecordId") for it in items], sort_keys=True).encode("utf-8")
        ).hexdigest()
        existing = (
            db.query(EvidenceRecord)
            .filter(EvidenceRecord.organisation_id == organisation_id, EvidenceRecord.hash_ref == batch_hash)
            .first()
        )
        if existing:
            return {"status": "ok", "events_observed": len(events), "skipped_duplicate": True}

        res = analyze_log_events(
            events=events,
            organisation_id=organisation_id,
            source_id="SRC-WIN-EVENTLOG",
        )
        res["finding"].hash_ref = batch_hash
        ev = persist_finding_and_correlate(db, res["finding"])
        return {"status": "ok", "events_observed": len(events), "finding_id": ev.finding_id, "severity": ev.severity}
    except Exception as exc:
        return {"status": "error", "error": str(exc)}


def run_all_collectors(db: Session, organisation_id: str = "ORG-001") -> dict[str, Any]:
    """Execute all 4 Level 2 collectors in one pass and update LAST_RUN_SUMMARY."""
    results = {
        "imap_email_poller": poll_imap_inbox(db, organisation_id),
        "folder_watcher": scan_inbox_directory(db, organisation_id),
        "host_network_snapshot": collect_host_network_snapshot(db, organisation_id),
        "windows_event_collector": collect_windows_security_logs(db, organisation_id),
    }
    LAST_RUN_SUMMARY["last_run_at"] = datetime.now(timezone.utc).isoformat()
    LAST_RUN_SUMMARY["results"] = results
    return {"last_run_at": LAST_RUN_SUMMARY["last_run_at"], "results": results}


def ingest_zeek_lines(db: Session, lines: list[str], organisation_id: str) -> dict[str, Any]:
    """Parse simplified Zeek TSV/JSON lines (src_ip, dst_ip, dst_port, domain, bytes_out) into Network Agent."""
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
    from app.coordinator.orchestrator import orchestrate_event_investigation

    orch = orchestrate_event_investigation(
        db=db,
        organisation_id=organisation_id,
        event_type="network",
        payload={"events": events, "source_id": "SRC-ZEEK-ADAPTER"},
        source_id="SRC-ZEEK-ADAPTER",
        source_type="zeek_tsv",
        title=f"Zeek network flow investigation ({len(events)} events)",
    )
    return {
        "events_parsed": len(events),
        "finding": orch["primary_finding"],
        "incident_id": orch["incident_id"],
        "investigation_id": orch["investigation_id"],
    }
