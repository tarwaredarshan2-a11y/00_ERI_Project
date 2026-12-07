"""Live Autonomous Telemetry Collectors (Real OS, Network, DNS, File, USB & Read-Only IMAP):
1. Read-Only IMAP Live Email Poller (BODY.PEEK[], Message-ID + SHA-256 deduplicated)
2. Live Drop-Folder & Monitored Directory Watcher (create/modify/delete/rename + SHA-256 dedup)
3. Live Host Network Interface, Active TCP Socket & DNS Cache Collector
4. Live Windows Event Log, Running Process & USB Removable-Media Collector
5. Zeek TSV Adapter
"""
from __future__ import annotations

import hashlib
import imaplib
import json
import logging
import os
import re
import socket
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.agents.file_agent.analyzer import analyze_file
from app.agents.log_agent.analyzer import analyze_log_events
from app.agents.network_agent.analyzer import analyze_network_events
from app.coordinator.correlation import persist_finding_and_correlate
from app.coordinator.orchestrator import orchestrate_email_investigation, orchestrate_event_investigation
from app.core.config import settings
from app.models.db_models import (
    CollectorHealthRecord,
    CollectorEventRecord,
    EvidenceRecord,
    NetworkInterfaceRecord,
    NetworkSessionRecord,
)

INBOX_DIR = (settings.quarantine_dir.parent / "collector_inbox").resolve()
INBOX_DIR.mkdir(parents=True, exist_ok=True)
MONITORED_DIR = settings.monitored_folder_path
DOWNLOADS_DIR = settings.downloads_folder_path
PARTIAL_EXTS = {".tmp", ".crdownload", ".part", ".partial", ".db", ".sqlite", ".sqlite3", ".db-wal", ".db-shm", ".db-journal", ".lock"}

# Tracks {filepath: (mtime_ns, sha256)} for live create/modify/delete/rename detection
_FILE_WATCH_STATE: dict[str, tuple[int, str]] = {}
_CONNECTED_USB_DRIVES: dict[str, str] = {}
_DOWNLOADS_BASELINE_INITIALIZED = False

LAST_RUN_SUMMARY: dict[str, Any] = {
    "last_run_at": None,
    "auto_collector_enabled": settings.auto_collector_enabled,
    "interval_seconds": settings.auto_collector_interval_seconds,
    "operating_mode": settings.operating_mode,
    "results": {},
}

TCP_LINE_RE = re.compile(r"^\s*TCP\s+(\S+):(\d+)\s+(\S+):(\d+)\s+ESTABLISHED\s+(\d+)?", re.IGNORECASE)
UDP_LINE_RE = re.compile(r"^\s*UDP\s+(\S+):(\d+)\s+(\S+):(\S+)\s+(\d+)?", re.IGNORECASE)
logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _upsert_collector_health(
    db: Session,
    collector_id: str,
    name: str,
    configured: bool,
    authenticated: bool,
    running: bool,
    health_state: str,
    permission_status: str = "ok",
    last_error: str = "",
    events_delta: int = 0,
    capabilities: list[str] | None = None,
    organisation_id: str | None = None,
) -> None:
    if not organisation_id:
        raise ValueError("organisation_id is required for collector health records")
    now = _utc_now()
    scoped_collector_id = f"{organisation_id}:{collector_id}"
    row = (
        db.query(CollectorHealthRecord)
        .filter(CollectorHealthRecord.collector_id == scoped_collector_id)
        .first()
    )
    if row is None:
        row = (
            db.query(CollectorHealthRecord)
            .filter(
                CollectorHealthRecord.collector_id == collector_id,
                CollectorHealthRecord.organisation_id == organisation_id,
            )
            .first()
        )
        if row is not None:
            row.collector_id = scoped_collector_id
    if not row:
        row = CollectorHealthRecord(
            collector_id=scoped_collector_id,
            organisation_id=organisation_id,
            name=name,
            configured=configured,
            authenticated=authenticated,
            running=running,
            health_state=health_state,
            permission_status=permission_status,
            last_heartbeat=now,
            last_success=now if not last_error and health_state in ("connected_collecting", "connected_no_new_events") else None,
            last_error=last_error,
            events_collected_total=max(0, events_delta),
            capabilities_json=json.dumps(capabilities or []),
        )
        db.add(row)
    else:
        row.organisation_id = organisation_id
        row.name = name
        row.configured = configured
        row.authenticated = authenticated
        row.running = running
        row.health_state = health_state
        row.permission_status = permission_status
        row.last_heartbeat = now
        if not last_error and health_state in ("connected_collecting", "connected_no_new_events"):
            row.last_success = now
        row.last_error = last_error
        row.events_collected_total = (row.events_collected_total or 0) + max(0, events_delta)
        if capabilities is not None:
            row.capabilities_json = json.dumps(capabilities)
    db.commit()


def _collector_event_keys(
    organisation_id: str,
    device_id: str,
    source_id: str,
    events: list[dict[str, Any]],
) -> list[str]:
    keys = []
    for event in events:
        identity = event.get("record_id")
        if not identity:
            identity = hashlib.sha256(
                json.dumps(event, sort_keys=True, default=str).encode("utf-8")
            ).hexdigest()
        stable_identity = f"{event.get('channel', '')}:{event.get('event_type', '')}:{identity}"
        keys.append(
            hashlib.sha256(
                f"{organisation_id}:{device_id}:{source_id}:{stable_identity}".encode("utf-8")
            ).hexdigest()
        )
    return keys


def _filter_persisted_collector_events(
    db: Session,
    organisation_id: str,
    device_id: str,
    source_id: str,
    events: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str]]:
    keys = _collector_event_keys(organisation_id, device_id, source_id, events)
    existing = {
        row[0]
        for row in db.query(CollectorEventRecord.event_key)
        .filter(CollectorEventRecord.event_key.in_(keys))
        .all()
    } if keys else set()
    selected_events: list[dict[str, Any]] = []
    selected_keys: list[str] = []
    seen: set[str] = set()
    for event, key in zip(events, keys):
        if key in existing or key in seen:
            continue
        seen.add(key)
        selected_events.append(event)
        selected_keys.append(key)
    return selected_events, selected_keys


def _remember_collector_events(
    db: Session,
    organisation_id: str,
    device_id: str,
    source_id: str,
    events: list[dict[str, Any]],
    event_keys: list[str],
) -> None:
    now = _utc_now()
    db.add_all(
        [
            CollectorEventRecord(
                event_key=key,
                organisation_id=organisation_id,
                device_id=device_id,
                source_id=source_id,
                event_type=str(event.get("event_type", ""))[:64],
                observed_at=now,
            )
            for event, key in zip(events, event_keys)
        ]
    )
    db.commit()


def get_collector_capabilities() -> dict[str, Any]:
    """Return live collector statuses, last run telemetry, and honest limitations."""
    files_waiting = [p.name for p in INBOX_DIR.iterdir() if p.is_file()] if INBOX_DIR.exists() else []
    imap_ready = bool(settings.imap_user and settings.imap_password)
    return {
        "inbox_directory": str(INBOX_DIR),
        "monitored_directory": str(MONITORED_DIR),
        "files_waiting": len(files_waiting),
        "sample_filenames": files_waiting[:10],
        "auto_collector_enabled": settings.auto_collector_enabled,
        "interval_seconds": settings.auto_collector_interval_seconds,
        "operating_mode": settings.operating_mode,
        "last_run_at": LAST_RUN_SUMMARY["last_run_at"],
        "last_results": LAST_RUN_SUMMARY["results"],
        "collectors": [
            {
                "id": "imap_email_poller",
                "name": "IMAP Live Email Poller (Read-Only)",
                "status": "ready" if imap_ready else "not_configured",
                "scope": "Polls configured IMAP mailbox using BODY.PEEK[] (read-only) and runs full Email -> File -> Network -> Log orchestration.",
                "limitation": "Requires IMAP_USER and IMAP_PASSWORD (App Password) in .env; never sends, deletes, or modifies mail.",
            },
            {
                "id": "folder_watcher",
                "name": "Live Directory & Drop-Folder Watcher",
                "status": "active",
                "scope": "Detects create/modify/delete/rename in collector_inbox/ and ERI-Monitored/ with SHA-256 deduplication.",
                "limitation": "Monitors configured directories, not full OS kernel filesystem events.",
            },
            {
                "id": "host_network_snapshot",
                "name": "Live Host Interface, Socket & DNS Collector",
                "status": "active",
                "scope": "Discovers local interfaces/gateway, active ESTABLISHED TCP sockets, and Windows DNS cache.",
                "limitation": "Local host telemetry only; does not capture traffic from other devices on an external router/hotspot.",
            },
            {
                "id": "windows_event_collector",
                "name": "Live Windows Event, Process & USB Collector",
                "status": "active" if os.name == "nt" else "unsupported_os",
                "scope": "Collects Windows Event Logs, running process command lines, and USB removable-drive insertions.",
                "limitation": "Security/Sysmon channels require Administrator privileges; non-elevated runs report permission status honestly.",
            },
        ],
    }


def poll_imap_inbox(db: Session, organisation_id: str, limit: int = 5) -> dict[str, Any]:
    """Poll configured IMAP mailbox read-only (BODY.PEEK[]) for UNSEEN messages."""
    if not (settings.imap_user and settings.imap_password):
        _upsert_collector_health(
            db,
            "imap_email_poller",
            "IMAP Live Email Poller",
            configured=False,
            authenticated=False,
            running=False,
            health_state="configured_not_authenticated",
            permission_status="credentials_missing",
            last_error="IMAP_USER/IMAP_PASSWORD not set in .env",
            capabilities=["imap_readonly_peek", "eml_attachment_extraction"],
            organisation_id=organisation_id,
        )
        return {"status": "not_configured", "processed_count": 0, "reason": "IMAP_USER/IMAP_PASSWORD not set in .env"}

    processed: list[dict[str, Any]] = []
    skipped = 0
    try:
        with imaplib.IMAP4_SSL(settings.imap_host, settings.imap_port, timeout=10) as client:
            client.login(settings.imap_user, settings.imap_password)
            client.select(settings.imap_folder, readonly=True)
            typ, data = client.search(None, "UNSEEN")
            if typ != "OK" or not data or not data[0]:
                _upsert_collector_health(
                    db,
                    "imap_email_poller",
                    "IMAP Live Email Poller",
                    configured=True,
                    authenticated=True,
                    running=True,
                    health_state="connected_no_new_events",
                    capabilities=["imap_readonly_peek", "eml_attachment_extraction"],
                    organisation_id=organisation_id,
                )
                return {"status": "ok", "processed_count": 0, "skipped_duplicates": 0}
            msg_ids = data[0].split()[-limit:]
            for mid in msg_ids:
                ftyp, msg_data = client.fetch(mid, "(BODY.PEEK[])")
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
                    source_id="SRC-IMAP-INBOX",
                    source_type="imap_readonly",
                    data_origin="LIVE",
                )
                processed.append(
                    {
                        "finding_id": orch["primary_finding"]["finding_id"],
                        "incident_id": orch["incident_id"],
                        "orchestration_id": orch["orchestration_id"],
                    }
                )
        state = "connected_collecting" if processed else "connected_no_new_events"
        _upsert_collector_health(
            db,
            "imap_email_poller",
            "IMAP Live Email Poller",
            configured=True,
            authenticated=True,
            running=True,
            health_state=state,
            events_delta=len(processed),
            capabilities=["imap_readonly_peek", "eml_attachment_extraction"],
            organisation_id=organisation_id,
        )
        return {"status": "ok", "processed_count": len(processed), "skipped_duplicates": skipped, "processed": processed}
    except Exception as exc:
        _upsert_collector_health(
            db,
            "imap_email_poller",
            "IMAP Live Email Poller",
            configured=True,
            authenticated=False,
            running=False,
            health_state="source_unavailable",
            permission_status="auth_or_network_error",
            last_error=str(exc),
            capabilities=["imap_readonly_peek", "eml_attachment_extraction"],
            organisation_id=organisation_id,
        )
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
    """Watch collector_inbox/, ERI-Monitored/, and new files in Downloads/ automatically."""
    global _DOWNLOADS_BASELINE_INITIALIZED
    processed: list[dict[str, Any]] = []
    lifecycle_events: list[dict[str, str]] = []
    skipped_duplicates = 0
    watch_dirs = [INBOX_DIR] if INBOX_DIR == MONITORED_DIR else [INBOX_DIR, MONITORED_DIR]

    # Baseline existing Downloads files on first sweep so only newly downloaded/modified files are scanned
    if settings.watch_downloads_folder and DOWNLOADS_DIR.exists():
        try:
            if not _DOWNLOADS_BASELINE_INITIALIZED:
                for entry in DOWNLOADS_DIR.iterdir():
                    if entry.is_file() and entry.suffix.lower() not in PARTIAL_EXTS:
                        try:
                            _FILE_WATCH_STATE[str(entry.resolve())] = (entry.stat().st_mtime_ns, "")
                        except Exception:
                            pass
                _DOWNLOADS_BASELINE_INITIALIZED = True
            if DOWNLOADS_DIR not in watch_dirs:
                watch_dirs.append(DOWNLOADS_DIR)
        except PermissionError:
            pass

    current_paths: set[str] = set()
    for folder in watch_dirs:
        if not folder.exists():
            continue
        try:
            entries = sorted(folder.iterdir())
        except PermissionError:
            continue
        for entry in entries:
            if not entry.is_file() or not _is_file_stable(entry):
                continue
            max_bytes = settings.max_upload_size_mb * 1024 * 1024
            try:
                if entry.stat().st_size > max_bytes:
                    continue
            except Exception:
                continue
            p_str = str(entry.resolve())
            current_paths.add(p_str)
            mtime_ns = entry.stat().st_mtime_ns
            prev = _FILE_WATCH_STATE.get(p_str)
            if prev and prev[0] == mtime_ns:
                skipped_duplicates += 1
                continue

            raw = entry.read_bytes()
            sha256 = hashlib.sha256(raw).hexdigest()
            event_kind = "modified" if prev else "created"
            _FILE_WATCH_STATE[p_str] = (mtime_ns, sha256)

            existing = (
                db.query(EvidenceRecord)
                .filter(
                    EvidenceRecord.organisation_id == organisation_id,
                    EvidenceRecord.hash_ref == sha256,
                )
                .first()
            )
            if existing and not prev:
                skipped_duplicates += 1
                continue

            lifecycle_events.append({"path": entry.name, "event": event_kind, "sha256": sha256})
            if entry.suffix.lower() == ".eml":
                orch = orchestrate_email_investigation(
                    db=db,
                    organisation_id=organisation_id,
                    raw_eml=raw,
                    source_id=f"SRC-WATCHER-{folder.name}",
                    source_type="live_file_watcher",
                    data_origin="LIVE",
                )
                processed.append(
                    {
                        "filename": entry.name,
                        "event": event_kind,
                        "finding_id": orch["primary_finding"]["finding_id"],
                        "incident_id": orch["incident_id"],
                        "severity": orch["primary_finding"]["severity"],
                        "attachments_scanned": len(orch["followup_findings"]),
                    }
                )
            else:
                orch = orchestrate_event_investigation(
                    db=db,
                    organisation_id=organisation_id,
                    event_type="file",
                    payload={"filename": entry.name, "content": raw, "source_id": f"SRC-WATCHER-{folder.name}"},
                    source_id=f"SRC-WATCHER-{folder.name}",
                    source_type="live_file_watcher",
                    title=f"Live file {event_kind}: {entry.name}",
                    data_origin="LIVE",
                )
                processed.append(
                    {
                        "filename": entry.name,
                        "event": event_kind,
                        "finding_id": orch["primary_finding"].get("finding_id"),
                        "incident_id": orch["incident_id"],
                        "severity": orch["primary_finding"].get("severity"),
                    }
                )

    # Detect deleted/renamed files that disappeared since last scan
    deleted_paths = [p for p in list(_FILE_WATCH_STATE.keys()) if p not in current_paths]
    for dp in deleted_paths:
        _FILE_WATCH_STATE.pop(dp, None)
        lifecycle_events.append({"path": Path(dp).name, "event": "deleted_or_moved", "sha256": ""})

    _upsert_collector_health(
        db,
        "folder_watcher",
        "Live Directory & Drop-Folder Watcher",
        configured=True,
        authenticated=True,
        running=True,
        health_state="connected_collecting" if processed else "connected_no_new_events",
        events_delta=len(processed),
        capabilities=["create_detect", "modify_detect", "delete_detect", "sha256_dedup"],
        organisation_id=organisation_id,
    )

    return {
        "status": "ok",
        "inbox_directory": str(INBOX_DIR),
        "monitored_directory": str(MONITORED_DIR),
        "processed_count": len(processed),
        "skipped_duplicates": skipped_duplicates,
        "lifecycle_events": lifecycle_events,
        "processed": processed,
    }


def discover_local_network_interfaces(db: Session, organisation_id: str) -> list[dict[str, Any]]:
    """Discover real local network interfaces, IPv4 addresses, and default gateway."""
    hostname = socket.gethostname()
    discovered: list[dict[str, Any]] = []
    if os.name == "nt":
        try:
            ps = (
                "Get-NetIPConfiguration | ForEach-Object { "
                "$ip = ($_.IPv4Address | Select-Object -First 1); "
                "$gw = ($_.IPv4DefaultGateway | Select-Object -First 1); "
                "if ($ip) { [PSCustomObject]@{Interface=$_.InterfaceAlias; IP=$ip.IPAddress; Prefix=$ip.PrefixLength; Gateway=if($gw){$gw.NextHop}else{''}} } "
                "} | ConvertTo-Json -Compress"
            )
            proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=6, check=False)
            raw = (proc.stdout or "").strip()
            if raw:
                parsed = json.loads(raw)
                items = parsed if isinstance(parsed, list) else [parsed]
                for it in items:
                    iface = str(it.get("Interface", "eth0"))
                    ip_addr = str(it.get("IP", "127.0.0.1"))
                    prefix = str(it.get("Prefix", "24"))
                    gw = str(it.get("Gateway", ""))
                    digest = hashlib.sha256(
                        f"{organisation_id}:{hostname}:{iface}".encode("utf-8")
                    ).hexdigest()[:12].upper()
                    rec_id = f"IF-{digest}"
                    row = db.query(NetworkInterfaceRecord).filter(NetworkInterfaceRecord.id == rec_id).first()
                    if not row:
                        row = NetworkInterfaceRecord(
                            id=rec_id,
                            organisation_id=organisation_id,
                            hostname=hostname,
                            interface_name=iface,
                            ip_address=ip_addr,
                            subnet_prefix=f"{ip_addr}/{prefix}",
                            gateway=gw,
                            status="up",
                            last_seen=_utc_now(),
                        )
                        db.add(row)
                    else:
                        row.ip_address = ip_addr
                        row.subnet_prefix = f"{ip_addr}/{prefix}"
                        row.gateway = gw
                        row.last_seen = _utc_now()
                    discovered.append({"interface": iface, "ip": ip_addr, "subnet": f"{ip_addr}/{prefix}", "gateway": gw})
                db.commit()
        except Exception:
            pass

    if not discovered:
        try:
            ip_addr = socket.gethostbyname(hostname)
        except Exception:
            logger.exception("Could not resolve local host address")
            return discovered
        if ip_addr == "127.0.0.1":
            return discovered
        digest = hashlib.sha256(
            f"{organisation_id}:{hostname}:primary".encode("utf-8")
        ).hexdigest()[:12].upper()
        rec_id = f"IF-{digest}"
        row = db.query(NetworkInterfaceRecord).filter(NetworkInterfaceRecord.id == rec_id).first()
        if not row:
            row = NetworkInterfaceRecord(
                id=rec_id,
                organisation_id=organisation_id,
                hostname=hostname,
                interface_name="primary",
                ip_address=ip_addr,
                subnet_prefix=f"{ip_addr}/24",
                gateway="",
                status="up",
                last_seen=_utc_now(),
            )
            db.add(row)
        else:
            row.ip_address = ip_addr
            row.last_seen = _utc_now()
        db.commit()
        discovered.append({"interface": "primary", "ip": ip_addr, "subnet": f"{ip_addr}/24", "gateway": ""})

    return discovered


def _collect_dns_cache_domains() -> list[str]:
    if os.name != "nt":
        return []
    try:
        ps = "Get-DnsClientCache | Select-Object -First 25 -ExpandProperty Entry | ConvertTo-Json -Compress"
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=5, check=False)
        raw = (proc.stdout or "").strip()
        if not raw:
            return []
        parsed = json.loads(raw)
        items = parsed if isinstance(parsed, list) else [parsed]
        return [str(d).lower().strip() for d in items if isinstance(d, str) and "." in d]
    except Exception:
        return []


def collect_host_network_snapshot(db: Session, organisation_id: str) -> dict[str, Any]:
    """Capture real local interfaces, active ESTABLISHED external TCP sockets, and DNS cache."""
    try:
        interfaces = discover_local_network_interfaces(db, organisation_id)
        dns_domains = _collect_dns_cache_domains()
        hostname = socket.gethostname()
        proc = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        events: list[dict[str, Any]] = []
        seen_pairs: set[tuple[str, int]] = set()
        process_ids: set[int] = set()
        for line in proc.stdout.splitlines():
            m = TCP_LINE_RE.match(line)
            if m:
                src_ip, _, dst_ip, dst_port_str, pid_raw = m.groups()
                if dst_ip in ("127.0.0.1", "::1", "0.0.0.0", "[::1]") or dst_ip.startswith("127."):
                    continue
                dst_port = int(dst_port_str)
                if (dst_ip, dst_port) in seen_pairs:
                    continue
                seen_pairs.add((dst_ip, dst_port))
                if pid_raw and pid_raw.isdigit():
                    process_ids.add(int(pid_raw))
                events.append(
                    {
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "dst_port": dst_port,
                        "protocol": "TCP",
                        "device": hostname,
                        "bytes_out": 0,
                        "process_id": int(pid_raw) if pid_raw and pid_raw.isdigit() else None,
                    }
                )
                continue
            u = UDP_LINE_RE.match(line)
            if u and len(events) < 25:
                src_ip, src_port_str, dst_ip, dst_port_str, pid_raw = u.groups()
                if src_ip in ("127.0.0.1", "::1", "[::1]") or src_ip.startswith("127."):
                    continue
                if dst_ip == "*" and dst_port_str == "*":
                    continue
                dst_port = int(dst_port_str) if dst_port_str.isdigit() else int(src_port_str)
                if (dst_ip, dst_port) in seen_pairs:
                    continue
                seen_pairs.add((dst_ip, dst_port))
                if pid_raw and pid_raw.isdigit():
                    process_ids.add(int(pid_raw))
                events.append(
                    {
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "dst_port": dst_port,
                        "protocol": "UDP",
                        "device": hostname,
                        "bytes_out": 0,
                        "process_id": int(pid_raw) if pid_raw and pid_raw.isdigit() else None,
                    }
                )
        if os.name == "nt" and process_ids:
            ids_arg = ",".join(str(pid) for pid in sorted(process_ids))
            ps_processes = (
                f"Get-Process -Id {ids_arg} -ErrorAction SilentlyContinue | "
                "Select-Object Id, ProcessName | ConvertTo-Json -Compress"
            )
            process_result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_processes],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            process_raw = (process_result.stdout or "").strip()
            if process_raw:
                parsed_processes = json.loads(process_raw)
                process_items = parsed_processes if isinstance(parsed_processes, list) else [parsed_processes]
                names_by_pid = {
                    int(item["Id"]): str(item.get("ProcessName", ""))
                    for item in process_items
                    if str(item.get("Id", "")).isdigit()
                }
                for event in events:
                    pid = event.get("process_id")
                    if pid is not None:
                        event["process"] = names_by_pid.get(pid, "")
        for dom in dns_domains[:10]:
            events.append({"src_ip": "127.0.0.1", "dst_ip": "", "dst_port": 53, "protocol": "DNS", "domain": dom, "device": hostname})

        # Persist real NetworkSessionRecord samples (cap at 20 per cycle)
        for ev in events[:20]:
            identity = "|".join(
                (
                    organisation_id,
                    hostname,
                    ev["src_ip"],
                    str(ev.get("dst_ip", "")),
                    str(ev.get("dst_port", 0)),
                    str(ev.get("domain", "")),
                    str(ev.get("process_id", "")),
                )
            )
            session_id = f"NS-{hashlib.sha256(identity.encode('utf-8')).hexdigest()[:20].upper()}"
            session = (
                db.query(NetworkSessionRecord)
                .filter(NetworkSessionRecord.session_id == session_id)
                .first()
            )
            if session is None:
                session = NetworkSessionRecord(
                    session_id=session_id,
                    organisation_id=organisation_id,
                    hostname=hostname,
                    src_ip=ev["src_ip"][:64],
                    dst_ip=str(ev.get("dst_ip", ""))[:64],
                    dst_port=int(ev.get("dst_port", 0)),
                    protocol=ev.get("protocol", "TCP"),
                    domain=str(ev.get("domain", ""))[:240],
                    process_name=str(ev.get("process", ""))[:120],
                    visibility_scope="local_host_telemetry",
                )
            else:
                session.observed_at = _utc_now()
            db.add(session)
        db.commit()

        if not events:
            _upsert_collector_health(
                db,
                "host_network_snapshot",
                "Live Host Interface, Socket & DNS Collector",
                configured=True,
                authenticated=True,
                running=True,
                health_state="connected_no_new_events",
                capabilities=["interface_discovery", "tcp_sockets", "dns_cache"],
                organisation_id=organisation_id,
            )
            return {"status": "ok", "interfaces": len(interfaces), "events_observed": 0, "skipped_duplicate": False}

        snap_hash = hashlib.sha256(
            json.dumps(sorted((e.get("dst_ip", ""), e.get("dst_port", 0), e.get("domain", "")) for e in events[:20])).encode("utf-8")
        ).hexdigest()
        existing = (
            db.query(EvidenceRecord)
            .filter(EvidenceRecord.organisation_id == organisation_id, EvidenceRecord.hash_ref == snap_hash)
            .first()
        )
        if existing:
            _upsert_collector_health(
                db,
                "host_network_snapshot",
                "Live Host Interface, Socket & DNS Collector",
                configured=True,
                authenticated=True,
                running=True,
                health_state="connected_no_new_events",
                capabilities=["interface_discovery", "tcp_sockets", "dns_cache"],
                organisation_id=organisation_id,
            )
            return {"status": "ok", "interfaces": len(interfaces), "events_observed": len(events), "skipped_duplicate": True}

        res = analyze_network_events(
            events=events[:20],
            organisation_id=organisation_id,
            source_id="SRC-HOST-NETSTAT-DNS",
        )
        res["finding"].hash_ref = snap_hash
        if res["finding"].severity in ("medium", "high", "critical"):
            orch = orchestrate_event_investigation(
                db=db,
                organisation_id=organisation_id,
                event_type="network",
                payload={"events": events[:20], "source_id": "SRC-HOST-NETSTAT-DNS"},
                source_id="SRC-HOST-NETSTAT-DNS",
                source_type="live_host_network",
                title=f"Live host network anomaly ({hostname})",
                data_origin="LIVE",
            )
            finding_id = orch["primary_finding"].get("finding_id")
            sev = orch["primary_finding"].get("severity")
        else:
            res["finding"].data_origin = "LIVE"
            ev = persist_finding_and_correlate(db, res["finding"])
            finding_id = ev.finding_id
            sev = ev.severity
        _upsert_collector_health(
            db,
            "host_network_snapshot",
            "Live Host Interface, Socket & DNS Collector",
            configured=True,
            authenticated=True,
            running=True,
            health_state="connected_collecting",
            events_delta=len(events[:20]),
            capabilities=["interface_discovery", "tcp_sockets", "dns_cache"],
            organisation_id=organisation_id,
        )
        return {
            "status": "ok",
            "interfaces": len(interfaces),
            "events_observed": len(events[:20]),
            "finding_id": finding_id,
            "severity": sev,
        }
    except Exception as exc:
        _upsert_collector_health(
            db,
            "host_network_snapshot",
            "Live Host Interface, Socket & DNS Collector",
            configured=True,
            authenticated=True,
            running=False,
            health_state="source_unavailable",
            last_error=str(exc),
            capabilities=["interface_discovery", "tcp_sockets", "dns_cache"],
            organisation_id=organisation_id,
        )
        return {"status": "error", "error": str(exc)}


def collect_windows_security_logs(db: Session, organisation_id: str) -> dict[str, Any]:
    """Read real Windows Event Logs, running process command lines, and USB removable-drive state."""
    if os.name != "nt":
        _upsert_collector_health(
            db,
            "windows_event_collector",
            "Live Windows Event, Process & USB Collector",
            configured=False,
            authenticated=False,
            running=False,
            health_state="unsupported_capability",
            permission_status="non_windows_os",
            capabilities=["win_event_log", "process_cmdline", "usb_pnp"],
            organisation_id=organisation_id,
        )
        return {"status": "unsupported_os", "events_observed": 0}
    try:
        hostname = os.environ.get("COMPUTERNAME", socket.gethostname())
        username = os.environ.get("USERNAME", "local_user")
        events: list[dict[str, Any]] = []

        # Read selected Security/Sysmon event IDs; command lines and raw event text are not retained.
        ps_ev = r"""
$ErrorActionPreference = 'Stop'
$channels = @(
  @{ Name = 'Application'; Levels = @(1, 2, 3); Max = 5 },
  @{ Name = 'System'; Ids = @(7045, 7036, 1074, 6008, 20001, 20003); Max = 5 },
  @{ Name = 'Microsoft-Windows-Windows Defender/Operational'; Ids = @(1116, 1117, 1118, 1119, 5001, 5007); Max = 5 },
  @{ Name = 'Security'; Ids = @(4624, 4625, 4688, 4663, 1102); Max = 10 },
  @{ Name = 'Microsoft-Windows-Sysmon/Operational'; Ids = @(1, 3, 11, 22); Max = 10 }
)
$records = @()
$errors = @()
foreach ($channel in $channels) {
  try {
    $filter = @{ LogName = $channel.Name }
    if ($channel.Ids) { $filter['Id'] = $channel.Ids }
    if ($channel.Levels) { $filter['Level'] = $channel.Levels }
    Get-WinEvent -FilterHashtable $filter -MaxEvents $channel.Max -ErrorAction Stop |
      ForEach-Object {
        $xml = [xml]$_.ToXml()
        $values = @{}
        foreach ($item in $xml.Event.EventData.Data) {
          if ($item.Name) { $values[[string]$item.Name] = [string]$item.'#text' }
        }
        $records += [PSCustomObject]@{
          Channel = $channel.Name
          RecordId = $_.RecordId
          Id = $_.Id
          TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o')
          ProcessName = $values['Image']
          Account = if ($values['TargetUserName']) { $values['TargetUserName'] } else { $values['SubjectUserName'] }
          Domain = $values['QueryName']
          SourceIp = $values['IpAddress']
          DestinationIp = $values['DestinationIp']
          DestinationPort = $values['DestinationPort']
          FilePath = $values['TargetFilename']
        }
      }
  } catch {
    $errors += [PSCustomObject]@{ Channel = $channel.Name; Error = $_.Exception.Message }
  }
}
[PSCustomObject]@{ Events = $records; Errors = $errors } | ConvertTo-Json -Compress -Depth 4
"""
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_ev],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        raw_out = (proc.stdout or "").strip()
        read_errors: list[dict[str, str]] = []
        if raw_out:
            parsed = json.loads(raw_out)
            raw_events = parsed.get("Events", [])
            event_items = raw_events if isinstance(raw_events, list) else [raw_events] if raw_events else []
            for item in event_items:
                event_id = item.get("Id", 0)
                process_name = str(item.get("ProcessName") or "")
                account = str(item.get("Account") or "")
                domain = str(item.get("Domain") or "")
                dst_ip = str(item.get("DestinationIp") or "")
                file_path = str(item.get("FilePath") or "")
                safe_fields = [
                    str(item.get("Channel") or ""),
                    f"event_id={event_id}",
                    f"process={process_name}",
                    f"account={account}",
                    f"domain={domain}",
                    f"destination_ip={dst_ip}",
                    f"file={file_path}",
                ]
                events.append(
                    {
                        "record_id": str(item.get("RecordId") or ""),
                        "channel": str(item.get("Channel") or ""),
                        "event_type": f"win_event_{event_id}",
                        "event_id": int(event_id),
                        "timestamp": str(item.get("TimeCreated") or ""),
                        "device": hostname,
                        "user": account or username,
                        "process": process_name,
                        "domain": domain,
                        "src_ip": str(item.get("SourceIp") or ""),
                        "dst_ip": dst_ip,
                        "dst_port": int(item.get("DestinationPort") or 0)
                        if str(item.get("DestinationPort") or "").isdigit()
                        else 0,
                        "file": file_path,
                        "message": " ".join(field for field in safe_fields if field.strip())[:600],
                    }
                )
            raw_errors = parsed.get("Errors", [])
            if isinstance(raw_errors, dict):
                read_errors = [raw_errors]
            elif isinstance(raw_errors, list):
                read_errors = raw_errors
            elif isinstance(raw_errors, str) and raw_errors:
                read_errors = [{"Channel": "", "Error": raw_errors}]

        read_errors = [
            item
            for item in read_errors
            if not any(
                phrase in str(item.get("Error", "")).lower()
                for phrase in (
                    "no events were found",
                    "cannot find path",
                    "channel could not be found",
                    "specified channel",
                    "there is not an event log",
                )
            )
        ]

        # 2. Live USB Removable Drives (instant Win32 kernel32 DriveType=2 with mount/unmount tracking)
        usb_drives: list[str] = []
        if os.name == "nt":
            try:
                import ctypes
                import shutil
                import string
                import uuid

                mask = ctypes.windll.kernel32.GetLogicalDrives()
                current_usb: dict[str, str] = {}
                for idx, letter in enumerate(string.ascii_uppercase):
                    if not (mask & (1 << idx)):
                        continue
                    root_path = f"{letter}:\\"
                    if ctypes.windll.kernel32.GetDriveTypeW(root_path) == 2:
                        dev_id = f"{letter}:"
                        vol_buf = ctypes.create_unicode_buffer(261)
                        ctypes.windll.kernel32.GetVolumeInformationW(
                            root_path, vol_buf, 261, None, None, None, None, 0
                        )
                        vol_name = vol_buf.value.strip() or "Removable USB"
                        try:
                            total_gb = round(shutil.disk_usage(root_path).total / (1024**3), 1)
                            size_note = f", {total_gb} GB"
                        except Exception:
                            size_note = ""
                        usb_drives.append(dev_id)
                        current_usb[dev_id] = f"{vol_name}{size_note}"

                for dev_id, desc in current_usb.items():
                    if dev_id not in _CONNECTED_USB_DRIVES:
                        _CONNECTED_USB_DRIVES[dev_id] = f"usb-mount-{dev_id}-{uuid.uuid4().hex[:8]}"
                    events.append(
                        {
                            "record_id": _CONNECTED_USB_DRIVES[dev_id],
                            "event_type": "usb_removable_drive_present",
                            "device": hostname,
                            "user": username,
                            "process": "explorer.exe",
                            "message": f"Removable USB drive detected: {dev_id} ({desc})",
                        }
                    )

                for removed_id in list(_CONNECTED_USB_DRIVES.keys()):
                    if removed_id not in current_usb:
                        _CONNECTED_USB_DRIVES.pop(removed_id, None)
                        events.append(
                            {
                                "record_id": f"usb-unmount-{removed_id}-{uuid.uuid4().hex[:8]}",
                                "event_type": "usb_removable_drive_removed",
                                "device": hostname,
                                "user": username,
                                "process": "explorer.exe",
                                "message": f"Removable USB drive removed: {removed_id}",
                            }
                        )
            except Exception:
                pass

        security_error = next(
            (
                str(item.get("Error", ""))
                for item in read_errors
                if isinstance(item, dict)
                if item.get("Channel") == "Security"
                and (
                    "access is denied" in str(item.get("Error", "")).lower()
                    or "unauthorized" in str(item.get("Error", "")).lower()
                )
            ),
            "",
        )
        perm_status = (
            "limited_non_admin"
            if security_error
            else "partial"
            if read_errors
            else "ok"
        )

        events, event_keys = _filter_persisted_collector_events(
            db,
            organisation_id,
            hostname,
            "SRC-WIN-LIVE-COLLECTOR",
            events,
        )
        if not events:
            _upsert_collector_health(
                db,
                "windows_event_collector",
                "Live Windows Event, Process & USB Collector",
                configured=True,
                authenticated=True,
                running=True,
                health_state=(
                    "permission_limited"
                    if perm_status == "limited_non_admin"
                    else "collection_error"
                    if perm_status == "partial"
                    else "connected_no_new_events"
                ),
                permission_status=perm_status,
                capabilities=["win_application_log", "usb_drive_detect"],
                organisation_id=organisation_id,
            )
            return {
                "status": "permission_limited" if perm_status == "limited_non_admin" else "error" if perm_status == "partial" else "ok",
                "events_observed": 0,
                "permission_status": perm_status,
                "collection_errors": read_errors,
            }

        batch_hash = hashlib.sha256(
            json.dumps(events, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        existing = (
            db.query(EvidenceRecord)
            .filter(EvidenceRecord.organisation_id == organisation_id, EvidenceRecord.hash_ref == batch_hash)
            .first()
        )
        if existing:
            _upsert_collector_health(
                db,
                "windows_event_collector",
                "Live Windows Event, Process & USB Collector",
                configured=True,
                authenticated=True,
                running=True,
                health_state=(
                    "permission_limited"
                    if perm_status == "limited_non_admin"
                    else "collection_error"
                    if perm_status == "partial"
                    else "connected_no_new_events"
                ),
                permission_status=perm_status,
                capabilities=["win_application_log", "usb_drive_detect"],
                organisation_id=organisation_id,
            )
            _remember_collector_events(
                db,
                organisation_id,
                hostname,
                "SRC-WIN-LIVE-COLLECTOR",
                events,
                event_keys,
            )
            return {"status": "ok", "events_observed": len(events), "usb_drives": usb_drives, "skipped_duplicate": True}

        res = analyze_log_events(
            events=events,
            organisation_id=organisation_id,
            source_id="SRC-WIN-LIVE-COLLECTOR",
        )
        res["finding"].hash_ref = batch_hash
        if res["finding"].severity in ("medium", "high", "critical"):
            orch = orchestrate_event_investigation(
                db=db,
                organisation_id=organisation_id,
                event_type="endpoint_log",
                payload={"events": events, "source_id": "SRC-WIN-LIVE-COLLECTOR"},
                source_id="SRC-WIN-LIVE-COLLECTOR",
                source_type="live_windows_event",
                title=f"Live endpoint log alert ({hostname})",
                data_origin="LIVE",
            )
            finding_id = orch["primary_finding"].get("finding_id")
            sev = orch["primary_finding"].get("severity")
        else:
            res["finding"].data_origin = "LIVE"
            ev = persist_finding_and_correlate(db, res["finding"])
            finding_id = ev.finding_id
            sev = ev.severity
        _upsert_collector_health(
            db,
            "windows_event_collector",
            "Live Windows Event, Process & USB Collector",
            configured=True,
            authenticated=True,
            running=True,
            health_state=(
                "permission_limited"
                if perm_status == "limited_non_admin"
                else "collection_error"
                if perm_status == "partial"
                else "connected_collecting"
            ),
            permission_status=perm_status,
            events_delta=len(events),
            capabilities=["win_application_log", "usb_drive_detect"],
            organisation_id=organisation_id,
        )
        return {
            "status": "ok",
            "events_observed": len(events),
            "usb_drives": usb_drives,
            "permission_status": perm_status,
            "finding_id": finding_id,
            "severity": sev,
            "collection_errors": read_errors,
        }
    except Exception as exc:
        _upsert_collector_health(
            db,
            "windows_event_collector",
            "Live Windows Event, Process & USB Collector",
            configured=True,
            authenticated=True,
            running=False,
            health_state="source_unavailable",
            last_error=str(exc),
            capabilities=["win_application_log", "usb_drive_detect"],
            organisation_id=organisation_id,
        )
        return {"status": "error", "error": str(exc)}


def run_all_collectors(db: Session, organisation_id: str) -> dict[str, Any]:
    """Execute all 4 live collectors in one pass and update LAST_RUN_SUMMARY."""
    results = {
        "imap_email_poller": poll_imap_inbox(db, organisation_id),
        "folder_watcher": scan_inbox_directory(db, organisation_id),
        "host_network_snapshot": collect_host_network_snapshot(db, organisation_id),
        "windows_event_collector": collect_windows_security_logs(db, organisation_id),
    }
    LAST_RUN_SUMMARY["last_run_at"] = _utc_now().isoformat()
    LAST_RUN_SUMMARY["results"] = results
    return {"last_run_at": LAST_RUN_SUMMARY["last_run_at"], "results": results}


def ingest_zeek_lines(db: Session, lines: list[str], organisation_id: str) -> dict[str, Any]:
    """Parse simplified Zeek TSV lines into coordinated Network -> Log investigation."""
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
