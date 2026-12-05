"""Standalone ERI Endpoint Collector (eri_collector.py).

Streams authorised host telemetry (heartbeat, active TCP sockets, Windows Event Logs)
to the ERI FastAPI ingestion API over HTTP/HTTPS—never touching SQLite directly.
Buffers batches locally in collector_buffer.json if the server is temporarily unreachable.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import socket
import subprocess
import time
from pathlib import Path

import httpx

DEFAULT_API_URL = os.getenv("ERI_API_URL", "http://127.0.0.1:8000")
DEFAULT_EMAIL = os.getenv("ERI_COLLECTOR_EMAIL", "admin@eri-sec.local")
DEFAULT_PASSWORD = os.getenv("ERI_COLLECTOR_PASSWORD", "ERI-Admin-2026!")
BUFFER_FILE = Path(__file__).resolve().parent / "collector_buffer.json"
TCP_LINE_RE = re.compile(r"^\s*TCP\s+(\S+):(\d+)\s+(\S+):(\d+)\s+ESTABLISHED", re.IGNORECASE)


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
    events: list[dict] = []
    try:
        proc = subprocess.run(["netstat", "-ano"], capture_output=True, text=True, timeout=5, check=False)
        seen: set[tuple[str, int]] = set()
        for line in proc.stdout.splitlines():
            m = TCP_LINE_RE.match(line)
            if not m:
                continue
            src_ip, _, dst_ip, dst_port = m.groups()
            if dst_ip in ("127.0.0.1", "::1", "0.0.0.0") or dst_ip.startswith("127."):
                continue
            pair = (dst_ip, int(dst_port))
            if pair in seen:
                continue
            seen.add(pair)
            events.append({"src_ip": src_ip, "dst_ip": dst_ip, "dst_port": int(dst_port), "protocol": "TCP"})
    except Exception:
        pass
    return events[:20]


def collect_windows_events(hostname: str) -> list[dict]:
    if os.name != "nt":
        return []
    try:
        ps = (
            "Get-WinEvent -LogName Application -MaxEvents 5 | "
            "Select-Object Id, ProviderName, Message | ConvertTo-Json -Compress"
        )
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=6, check=False)
        raw = (proc.stdout or "").strip()
        if not raw:
            return []
        parsed = json.loads(raw)
        items = parsed if isinstance(parsed, list) else [parsed]
        return [
            {
                "event_type": f"win_event_{it.get('Id', 0)}",
                "device": hostname,
                "user": os.environ.get("USERNAME", "local_user"),
                "process": str(it.get("ProviderName", "windows")),
                "message": str(it.get("Message", ""))[:300],
            }
            for it in items
        ]
    except Exception:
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


def run_cycle(api_url: str, email: str, password: str) -> None:
    ident = get_device_identity()
    batch = {
        "device_id": ident["device_id"],
        "hostname": ident["hostname"],
        "collector_version": "1.0.0",
        "log_events": collect_windows_events(ident["hostname"]),
        "network_events": collect_network_snapshot(),
    }
    pending = _load_buffer()
    pending.append(batch)

    try:
        with httpx.Client(base_url=api_url, timeout=10.0) as client:
            login_res = client.post("/api/auth/login", json={"email": email, "password": password})
            login_res.raise_for_status()
            headers = {"Authorization": f"Bearer {login_res.json()['access_token']}"}
            client.post("/api/agents/collectors/heartbeat", headers=headers, json=ident).raise_for_status()
            for item in pending:
                client.post("/api/agents/collectors/ingest", headers=headers, json=item).raise_for_status()
        _save_buffer([])
        print(f"[ERI Collector] Delivered {len(pending)} batch(es) for {ident['device_id']}")
    except Exception as exc:
        _save_buffer(pending)
        print(f"[ERI Collector] Server unreachable ({exc}); buffered {len(pending)} batch(es) locally.")


def main() -> None:
    parser = argparse.ArgumentParser(description="ERI Authorised Endpoint Collector")
    parser.add_argument("--once", action="store_true", help="Run a single collection cycle and exit")
    parser.add_argument("--interval", type=int, default=30, help="Polling interval in seconds")
    args = parser.parse_args()

    print("=== ERI Authorised Endpoint Collector ===")
    print(f"Scope: Host heartbeat, active TCP socket metadata, recent Windows Application logs -> {DEFAULT_API_URL}")
    if args.once:
        run_cycle(DEFAULT_API_URL, DEFAULT_EMAIL, DEFAULT_PASSWORD)
        return
    while True:
        run_cycle(DEFAULT_API_URL, DEFAULT_EMAIL, DEFAULT_PASSWORD)
        time.sleep(max(10, args.interval))


if __name__ == "__main__":
    main()
