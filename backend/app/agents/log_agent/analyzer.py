"""Log Analysis Agent — endpoint authentication, process execution, and Sigma-style sequence rules."""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any

from app.schemas.finding import FindingSchema

ENCODED_PS_RE = re.compile(r"powershell.*(?:-enc|-encodedcommand|frombase64string)", re.I)
PRIV_ESC_RE = re.compile(r"(?:sudo|SeDebugPrivilege|net\s+localgroup\s+administrators|usermod\s+-aG)", re.I)


def analyze_log_events(
    events: list[dict[str, Any]],
    organisation_id: str,
    source_id: str = "SRC-LOG-INGEST",
) -> dict[str, Any]:
    """Analyze endpoint authentication and process events using Sigma-style rules."""
    now = datetime.now(timezone.utc)
    detections: list[str] = []
    usb_notes: list[str] = []
    users: list[str] = []
    devices: list[str] = []
    ips: list[str] = []
    max_sev = "informational"
    failed_count = 0
    saw_success_after_fail = False

    def bump(sev: str) -> None:
        nonlocal max_sev
        order = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        if order.get(sev, 0) > order.get(max_sev, 0):
            max_sev = sev

    for ev in events:
        user = str(ev.get("user") or ev.get("username") or "").strip()
        device = str(ev.get("device") or ev.get("hostname") or "").strip()
        ip = str(ev.get("source_ip") or ev.get("ip") or "").strip()
        event_type = str(ev.get("event_type") or "").lower()
        process = str(ev.get("process") or "").lower()
        parent = str(ev.get("parent_process") or "").lower()
        cmdline = str(ev.get("command_line") or ev.get("message") or "")

        if user:
            users.append(user)
        if device:
            devices.append(device)
        if ip:
            ips.append(ip)

        if "auth_fail" in event_type or "failed_login" in event_type:
            failed_count += 1
        elif ("auth_success" in event_type or "login_success" in event_type) and failed_count >= 3:
            saw_success_after_fail = True

        if parent in ("winword.exe", "excel.exe", "outlook.exe", "acrord32.exe") and process in (
            "powershell.exe",
            "cmd.exe",
            "wscript.exe",
            "mshta.exe",
        ):
            detections.append(f"Suspicious Office/PDF child process: {parent} -> {process}")
            bump("high")

        if ENCODED_PS_RE.search(cmdline):
            detections.append("Encoded or obfuscated PowerShell command execution")
            bump("high")

        if PRIV_ESC_RE.search(cmdline):
            detections.append("Privilege-change or administrative group modification observed")
            bump("medium")

        if event_type in ("usb_removable_drive_present", "usb_removable_drive_removed") and cmdline:
            usb_notes.append(cmdline)
            bump("low")

    if saw_success_after_fail:
        detections.append(f"Temporal sequence: {failed_count} failed auth attempts followed by successful login")
        bump("high")
    elif failed_count >= 5:
        detections.append(f"Repeated authentication failures ({failed_count} events)")
        bump("medium")

    finding_id = f"L-{uuid.uuid4().hex[:6].upper()}"
    evidence_id = f"EVID-{uuid.uuid4().hex[:6].upper()}"

    summary_parts = list(dict.fromkeys(detections + usb_notes))
    summary_text = (
        "; ".join(summary_parts)
        if summary_parts
        else "No suspicious authentication or process sequences detected."
    )

    finding = FindingSchema(
        finding_id=finding_id,
        evidence_id=evidence_id,
        agent_name="log_analysis",
        organisation_id=organisation_id,
        source_id=source_id,
        finding_type="suspicious_endpoint_sequence" if detections else ("usb_device_observed" if usb_notes else "endpoint_logs_inspected"),
        severity=max_sev,
        confidence="high" if detections else "medium",
        confidence_method="sigma_and_temporal_sequence_rules",
        event_time=now,
        observed_at=now,
        title=f"Log analysis: {len(events)} endpoint event(s)",
        summary=summary_text,
        raw_excerpt=f"Events={len(events)} Users={users[:3]} Devices={devices[:3]} FailedAuth={failed_count}",
        entities={
            "user": users[0] if users else None,
            "device": devices[0] if devices else None,
            "ip": ips[0] if ips else None,
        },
        limitations=["Requires continuous endpoint log forwarding for complete process lineage"],
        method="sigma_and_sequence_engine",
    )

    return {
        "finding": finding,
        "detections": list(dict.fromkeys(detections)),
        "events_processed": len(events),
    }
