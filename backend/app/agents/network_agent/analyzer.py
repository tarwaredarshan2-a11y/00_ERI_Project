"""Network Security Agent — DNS anomaly detection, suspicious destination, and flow analysis."""
from __future__ import annotations

import math
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from app.schemas.finding import FindingSchema

SUSPICIOUS_TLDS = {".xyz", ".top", ".tk", ".click", ".zip", ".gq", ".ml"}
SUSPICIOUS_PORTS = {4444, 5555, 1337, 6667, 31337, 9001}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def analyze_network_events(
    events: list[dict[str, Any]],
    organisation_id: str = "ORG-001",
    source_id: str = "SRC-NET-INGEST",
) -> dict[str, Any]:
    """Inspect network flow and DNS records for anomalies."""
    now = datetime.now(timezone.utc)
    anomalies: list[str] = []
    domains: list[str] = []
    dest_ips: list[str] = []
    src_ips: list[str] = []
    max_sev = "informational"

    def bump(sev: str) -> None:
        nonlocal max_sev
        order = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        if order.get(sev, 0) > order.get(max_sev, 0):
            max_sev = sev

    for ev in events:
        src_ip = str(ev.get("src_ip") or ev.get("source_ip") or "")
        dst_ip = str(ev.get("dst_ip") or ev.get("destination_ip") or "")
        dst_port = int(ev.get("dst_port") or ev.get("destination_port") or 0)
        domain = str(ev.get("domain") or ev.get("query") or "").lower().strip()
        bytes_out = int(ev.get("bytes_out") or ev.get("bytes_transferred") or 0)

        if src_ip:
            src_ips.append(src_ip)
        if dst_ip:
            dest_ips.append(dst_ip)
        if domain:
            domains.append(domain)
            if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
                anomalies.append(f"Suspicious TLD queried/contacted: {domain}")
                bump("medium")
            label = domain.split(".")[0]
            if len(domain) > 55 or _shannon_entropy(label) > 3.8:
                anomalies.append(f"High-entropy or abnormally long DNS label: {domain}")
                bump("high")

        if dst_port in SUSPICIOUS_PORTS:
            anomalies.append(f"Connection to uncommon/C2-associated port {dst_port} ({dst_ip})")
            bump("high")

        if bytes_out > 50_000_000:
            anomalies.append(f"Large outbound transfer ({bytes_out:,} bytes) to {dst_ip or domain}")
            bump("medium")

    finding_id = f"N-{uuid.uuid4().hex[:6].upper()}"
    evidence_id = f"EVID-{uuid.uuid4().hex[:6].upper()}"

    finding = FindingSchema(
        finding_id=finding_id,
        evidence_id=evidence_id,
        agent_name="network_security",
        organisation_id=organisation_id,
        source_id=source_id,
        finding_type="network_anomaly" if anomalies else "network_flow_inspected",
        severity=max_sev,
        confidence="high" if anomalies else "medium",
        confidence_method="dns_entropy_and_port_heuristics",
        event_time=now,
        observed_at=now,
        title=f"Network analysis: {len(events)} flow/DNS event(s)",
        summary="; ".join(dict.fromkeys(anomalies)) if anomalies else "No suspicious DNS or flow anomalies detected.",
        raw_excerpt=f"Events={len(events)} Domains={domains[:5]} DestIPs={dest_ips[:5]}",
        entities={
            "ip": dest_ips[0] if dest_ips else (src_ips[0] if src_ips else None),
            "source_ip": src_ips[0] if src_ips else None,
            "domain": domains[0] if domains else None,
        },
        limitations=["Encrypted TLS payload content not inspected; metadata-only analysis"],
        method="zeek_flow_dns_anomaly_engine",
    )

    return {
        "finding": finding,
        "anomalies": list(dict.fromkeys(anomalies)),
        "events_analysed": len(events),
    }
