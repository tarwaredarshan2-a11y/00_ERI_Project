"""Standalone ERI Endpoint Collector (eri_collector.py).

Streams authorised host telemetry (heartbeat, active TCP sockets, Windows Event Logs)
to the ERI FastAPI ingestion API over HTTP/HTTPS—never touching SQLite directly.
Buffers batches locally in collector_buffer.json if the server is temporarily unreachable.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import platform
import re
import socket
import subprocess
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env", override=False)

DEFAULT_API_URL = os.getenv("ERI_API_URL", "http://127.0.0.1:8000")
DEFAULT_TOKEN = os.getenv("ERI_COLLECTOR_TOKEN", "")
BUFFER_FILE = Path(__file__).resolve().parent / "collector_buffer.json"
TCP_LINE_RE = re.compile(
    r"^\s*TCP\s+(\S+):(\d+)\s+(\S+):(\d+)\s+ESTABLISHED\s+(\d+)?",
    re.IGNORECASE,
)
logger = logging.getLogger("eri_collector")
WINDOWS_LOG_COLLECTION_STATUS: dict[str, object] = {
    "permission_status": "not_reported",
    "errors": [],
}
NETWORK_COLLECTION_ERRORS: list[str] = []


def get_device_identity() -> dict[str, str]:
    hostname = socket.gethostname()
    try:
        ip_addr = socket.gethostbyname(hostname)
    except Exception:
        ip_addr = "127.0.0.1"
    return {
        "device_id": f"DEV-{hostname.upper()[:16]}",
        "hostname": hostname,
        "os": f"{platform.system()} {platform.release()}",
        "ip_address": ip_addr,
    }


def collect_network_snapshot() -> list[dict]:
    NETWORK_COLLECTION_ERRORS.clear()
    events: list[dict] = []
    try:
        proc = subprocess.run(["netstat", "-ano"], capture_output=True, text=True, timeout=5, check=False)
        if proc.returncode != 0:
            NETWORK_COLLECTION_ERRORS.append(
                (proc.stderr or "netstat exited with a non-zero status").strip()[:500]
            )
        seen: set[tuple[str, int]] = set()
        pids: set[int] = set()
        for line in proc.stdout.splitlines():
            m = TCP_LINE_RE.match(line)
            if not m:
                continue
            src_ip, _, dst_ip, dst_port, pid = m.groups()
            if dst_ip in ("127.0.0.1", "::1", "0.0.0.0") or dst_ip.startswith("127."):
                continue
            pair = (dst_ip, int(dst_port))
            if pair in seen:
                continue
            seen.add(pair)
            if pid.isdigit():
                pids.add(int(pid))
            events.append(
                {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": int(dst_port),
                    "protocol": "TCP",
                    "process_id": int(pid) if pid.isdigit() else None,
                }
            )
        if os.name == "nt" and pids:
            ids_arg = ",".join(str(pid) for pid in sorted(pids))
            ps = f"Get-Process -Id {ids_arg} -ErrorAction SilentlyContinue | Select-Object Id, ProcessName | ConvertTo-Json -Compress"
            proc_names = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc_names.returncode != 0:
                NETWORK_COLLECTION_ERRORS.append(
                    (proc_names.stderr or "Process-name lookup failed").strip()[:500]
                )
            raw = (proc_names.stdout or "").strip()
            if raw:
                parsed = json.loads(raw)
                items = parsed if isinstance(parsed, list) else [parsed]
                names = {int(item["Id"]): str(item.get("ProcessName", "")) for item in items if str(item.get("Id", "")).isdigit()}
                for event in events:
                    pid = event.pop("process_id", None)
                    if pid is not None:
                        event["process"] = names.get(pid, "")
    except Exception:
        logger.exception("Could not collect local TCP connection metadata")
        NETWORK_COLLECTION_ERRORS.append("Could not collect local TCP connection metadata")
    return events[:20]


def collect_windows_events(hostname: str) -> list[dict]:
    WINDOWS_LOG_COLLECTION_STATUS["permission_status"] = "not_applicable"
    WINDOWS_LOG_COLLECTION_STATUS["errors"] = []
    if os.name != "nt":
        return []
    try:
        ps = r"""
$ErrorActionPreference = 'Stop'
$errors = @()
$channels = @(
  @{ Name = 'Security'; Ids = @(4624, 4625, 4688, 4663, 1102) },
  @{ Name = 'Microsoft-Windows-Sysmon/Operational'; Ids = @(1, 3, 11, 22) }
)
$records = @()
foreach ($channel in $channels) {
  try {
    Get-WinEvent -FilterHashtable @{ LogName = $channel.Name; Id = $channel.Ids } -MaxEvents 10 -ErrorAction Stop |
      ForEach-Object {
        $xml = [xml]$_.ToXml()
        $values = @{}
        foreach ($item in $xml.Event.EventData.Data) {
          if ($item.Name) { $values[[string]$item.Name] = [string]$item.'#text' }
        }
        $records += [PSCustomObject]@{
          Channel = $channel.Name
          Id = $_.Id
          RecordId = $_.RecordId
          TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o')
          ProcessName = $values['Image']
          Account = if ($values['TargetUserName']) { $values['TargetUserName'] } else { $values['SubjectUserName'] }
          Domain = $values['QueryName']
          DestinationIp = $values['DestinationIp']
          FilePath = $values['TargetFilename']
        }
      }
  } catch {
    if ($_.Exception.Message -notmatch 'No events were found') {
      $errors += "$($channel.Name): $($_.Exception.Message)"
    }
  }
}
[PSCustomObject]@{ Records = $records; Errors = $errors } | ConvertTo-Json -Compress -Depth 4
"""
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        raw = (proc.stdout or "").strip()
        if not raw:
            if proc.returncode != 0:
                WINDOWS_LOG_COLLECTION_STATUS["permission_status"] = "error"
                WINDOWS_LOG_COLLECTION_STATUS["errors"] = [
                    (proc.stderr or "PowerShell event query failed").strip()[:500]
                ]
            else:
                WINDOWS_LOG_COLLECTION_STATUS["permission_status"] = "ok"
            return []
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError("Unexpected Windows event collector response")
        raw_errors = result.get("Errors", [])
        if isinstance(raw_errors, str):
            raw_errors = [raw_errors]
        errors = [str(error)[:500] for error in raw_errors if error]
        WINDOWS_LOG_COLLECTION_STATUS["errors"] = errors
        access_denied = any(
            "access is denied" in error.lower() or "unauthorized" in error.lower()
            for error in errors
        )
        WINDOWS_LOG_COLLECTION_STATUS["permission_status"] = (
            "limited_non_admin" if access_denied else "partial" if errors else "ok"
        )
        items = result.get("Records", [])
        if not isinstance(items, list):
            items = [items] if items else []
        return [
            {
                "event_type": f"win_event_{it.get('Id', 0)}",
                "event_id": int(it.get("Id", 0)),
                "record_id": str(it.get("RecordId") or ""),
                "channel": str(it.get("Channel") or ""),
                "timestamp": str(it.get("TimeCreated", "")),
                "device": hostname,
                "user": str(it.get("Account") or os.environ.get("USERNAME", "local_user")),
                "process": str(it.get("ProcessName", "")),
                "domain": str(it.get("Domain", "")),
                "dst_ip": str(it.get("DestinationIp", "")),
                "file": str(it.get("FilePath", "")),
                "message": (
                    f"{it.get('Channel', '')} event_id={it.get('Id', 0)} "
                    f"process={it.get('ProcessName', '')} account={it.get('Account', '')} "
                    f"domain={it.get('Domain', '')} destination_ip={it.get('DestinationIp', '')} "
                    f"file={it.get('FilePath', '')}"
                )[:600],
            }
            for it in items
        ]
    except Exception:
        logger.exception("Could not read Windows Security/Sysmon telemetry")
        WINDOWS_LOG_COLLECTION_STATUS["permission_status"] = "error"
        WINDOWS_LOG_COLLECTION_STATUS["errors"] = ["Windows event query or response parsing failed"]
        return []


def _load_buffer() -> list[dict]:
    if BUFFER_FILE.exists():
        try:
            return json.loads(BUFFER_FILE.read_text(encoding="utf-8"))
        except Exception:
            return []
    return []


def _save_buffer(batches: list[dict]) -> None:
    BUFFER_FILE.write_text(json.dumps(batches[-20:], indent=2), encoding="utf-8")


def run_cycle(api_url: str, token: str) -> None:
    if not token:
        raise RuntimeError("Set ERI_COLLECTOR_TOKEN in backend/collector/.env before starting the endpoint collector.")
    parsed_url = urlparse(api_url)
    if parsed_url.scheme != "https" and parsed_url.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise RuntimeError("Use HTTPS for the endpoint collector when connecting to a non-local ERI server.")
    ident = get_device_identity()
    log_events = collect_windows_events(ident["hostname"])
    network_events = collect_network_snapshot()
    collection_errors = list(WINDOWS_LOG_COLLECTION_STATUS["errors"])
    collection_errors.extend(NETWORK_COLLECTION_ERRORS)
    batch = {
        "device_id": ident["device_id"],
        "hostname": ident["hostname"],
        "collector_version": "1.0.0",
        "log_events": log_events,
        "network_events": network_events,
        "permission_status": WINDOWS_LOG_COLLECTION_STATUS["permission_status"],
        "collection_errors": collection_errors[:20],
    }
    pending = _load_buffer()
    pending.append(batch)

    try:
        with httpx.Client(base_url=api_url, timeout=10.0) as client:
            headers = {"X-ERI-Collector-Token": token}
            client.post("/api/agents/collectors/heartbeat", headers=headers, json=ident).raise_for_status()
            for item in pending:
                client.post("/api/agents/collectors/ingest", headers=headers, json=item).raise_for_status()
        _save_buffer([])
        print(f"[ERI Collector] Delivered {len(pending)} batch(es) for {ident['device_id']}")
    except Exception as exc:
        _save_buffer(pending)
        print(f"[ERI Collector] Server unreachable ({exc}); buffered {len(pending)} batch(es) locally.")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description="ERI Authorised Endpoint Collector")
    parser.add_argument("--once", action="store_true", help="Run a single collection cycle and exit")
    parser.add_argument("--interval", type=int, default=30, help="Polling interval in seconds")
    args = parser.parse_args()

    print("=== ERI Authorised Endpoint Collector ===")
    print(f"Scope: Host heartbeat, selected Windows events, process-attributed TCP metadata -> {DEFAULT_API_URL}")
    if not DEFAULT_TOKEN:
        parser.error("Set ERI_COLLECTOR_TOKEN in backend/collector/.env before starting the endpoint collector.")
    if args.once:
        run_cycle(DEFAULT_API_URL, DEFAULT_TOKEN)
        return
    while True:
        run_cycle(DEFAULT_API_URL, DEFAULT_TOKEN)
        time.sleep(max(10, args.interval))


if __name__ == "__main__":
    main()
