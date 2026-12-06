"""Network Security Agent — Bounded 7-Step Investigation Loop (Perception -> Decision -> Action -> Observation -> Reassessment -> Finalize) with 9 Tools & Optional Ollama Mode."""
from __future__ import annotations

import json
import math
import os
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from app.schemas.finding import FindingSchema

MAX_STEPS = 7
SUSPICIOUS_TLDS = {".xyz", ".top", ".tk", ".click", ".zip", ".gq", ".ml"}
SUSPICIOUS_PORTS = {4444, 5555, 1337, 6667, 31337, 9001}

MITRE_CONTEXT = {
    "T1046": "MITRE ATT&CK T1046 — Network Service Scanning (port reconnaissance)",
    "T1071.001": "MITRE ATT&CK T1071.001 — Application Layer Protocol: Web Protocols (C2 over HTTP/HTTPS)",
    "T1041": "MITRE ATT&CK T1041 — Exfiltration Over C2 Channel (large outbound transfer)",
}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# --- 9 Registered Investigation Tools ---

def _tool_analyze_pcap(events: list[dict[str, Any]]) -> dict[str, Any]:
    protocols = sorted({str(e["protocol"]) for e in events if e.get("protocol")})
    byte_values = []
    for event in events:
        value = event.get("bytes_out")
        if value is None:
            value = event.get("bytes_transferred")
        if value is not None:
            byte_values.append(int(value))
    protocol_summary = ", ".join(protocols) if protocols else "not supplied"
    byte_summary = f"{sum(byte_values)}" if byte_values else "not supplied"
    return {
        "tool": "analyze_pcap",
        "summary": f"Summarised {len(events)} supplied flow record(s); protocols={protocol_summary}, bytes_out={byte_summary}.",
        "note": "Metadata summary of supplied flow records (not a raw packet/PCAP deep-packet parser).",
    }


def _tool_detect_beaconing(events: list[dict[str, Any]]) -> dict[str, Any]:
    beacon_hits: list[str] = []
    for e in events:
        conns = int(e["connections"]) if e.get("connections") is not None else None
        interval = e.get("interval_seconds")
        jitter = float(e["jitter"]) if e.get("jitter") is not None else None
        dst = e.get("dst_ip") or e.get("domain") or "unknown"
        if (conns is not None and conns >= 5) or interval is not None:
            details = [f"Periodic pattern to {dst}"]
            if conns is not None:
                details.append(f"connections={conns}")
            if interval is not None:
                details.append(f"interval={interval}s")
            if jitter is not None:
                details.append(f"jitter={jitter:.2f}")
            beacon_hits.append(
                f"{details[0]} ({', '.join(details[1:])})" if len(details) > 1 else details[0]
            )
    return {
        "tool": "detect_beaconing",
        "beacon_like": bool(beacon_hits),
        "details": beacon_hits or ["No periodic multi-connection beaconing intervals supplied."],
    }


def _tool_check_ip_reputation(events: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "tool": "check_ip_reputation",
        "flagged_ips": [],
        "checked": False,
        "note": "No live threat-intelligence provider is configured; IP reputation was not assessed.",
    }


def _tool_find_related_hosts(events: list[dict[str, Any]]) -> dict[str, Any]:
    hosts = sorted({str(e.get("src_ip") or e.get("source_ip") or "") for e in events if e.get("src_ip") or e.get("source_ip")})
    return {"tool": "find_related_hosts", "internal_hosts": hosts}


def _tool_analyze_ports(events: list[dict[str, Any]]) -> dict[str, Any]:
    suspicious = []
    ports = set()
    port_scan_detected = False
    for e in events:
        port = int(e.get("dst_port") or e.get("destination_port") or e.get("port") or 0)
        dst_ip = str(e.get("dst_ip") or e.get("destination_ip") or "")
        conns = int(e.get("connections") or 0)
        interval_min = e.get("interval_minutes")
        if port:
            ports.add(port)
        if port in SUSPICIOUS_PORTS:
            suspicious.append(f"Connection to uncommon/C2-associated port {port} ({dst_ip})")
        if port == 445 and (conns >= 10 or (interval_min is not None and float(interval_min) <= 5)):
            port_scan_detected = True
            suspicious.append(
                f"Rapid SMB port-445 probing ({conns or 'multiple'} connections to {dst_ip or 'target'})"
            )
    if len(ports) >= 5:
        port_scan_detected = True
        suspicious.append(f"Multi-port reconnaissance pattern across {len(ports)} distinct destination ports")
    return {
        "tool": "analyze_ports",
        "findings": suspicious,
        "distinct_ports": sorted(ports),
        "port_scan_detected": port_scan_detected,
    }


def _tool_analyze_dns(events: list[dict[str, Any]]) -> dict[str, Any]:
    findings = []
    for e in events:
        domain = str(e.get("domain") or e.get("query") or "").lower().strip()
        if not domain:
            continue
        if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
            findings.append(f"Suspicious TLD queried/contacted: {domain}")
        label = domain.split(".")[0]
        if len(domain) > 55 or _shannon_entropy(label) > 3.8:
            findings.append(f"High-entropy or abnormally long DNS label: {domain}")
    return {"tool": "analyze_dns", "findings": findings}


def _tool_search_network_logs(events: list[dict[str, Any]]) -> dict[str, Any]:
    large_transfers = []
    for e in events:
        bytes_value = e.get("bytes_out")
        if bytes_value is None:
            bytes_value = e.get("bytes_transferred")
        if bytes_value is None:
            continue
        bytes_out = int(bytes_value)
        dst = str(e.get("dst_ip") or e.get("domain") or "unknown")
        if bytes_out > 50_000_000:
            large_transfers.append(f"Large outbound transfer ({bytes_out:,} bytes) to {dst}")
    return {"tool": "search_network_logs", "large_transfers": large_transfers}


def _tool_request_log_agent_investigation(anomalies: list[str]) -> dict[str, Any]:
    return {
        "tool": "request_log_agent_investigation",
        "corroboration_recommended": bool(anomalies),
        "reason": "Endpoint process/log corroboration recommended via ERI Coordinator." if anomalies else "No endpoint corroboration needed.",
    }


def _tool_get_mitre_context(has_ports: bool, has_dns_or_beacon: bool, has_exfil: bool) -> dict[str, Any]:
    techniques = []
    if has_ports:
        techniques.append(MITRE_CONTEXT["T1046"])
    if has_dns_or_beacon:
        techniques.append(MITRE_CONTEXT["T1071.001"])
    if has_exfil:
        techniques.append(MITRE_CONTEXT["T1041"])
    return {"tool": "get_mitre_context", "techniques": techniques}


def _try_ollama_decision(state_summary: str, available_tools: list[str]) -> str | None:
    """Optional Ollama Llama 3.2 decision call when ERI_USE_OLLAMA=true; returns None if unavailable."""
    if os.getenv("ERI_USE_OLLAMA", "false").lower() != "true":
        return None
    try:
        import ollama  # type: ignore

        model = os.getenv("OLLAMA_MODEL", "llama3.2")
        prompt = (
            f"You are the ERI Network Security Agent. Available unused tools: {available_tools}. "
            f"State: {state_summary}. Reply ONLY with JSON: {{\"action\": \"<tool_name>\"}} or {{\"action\": \"FINALIZE\"}}."
        )
        resp = ollama.chat(model=model, messages=[{"role": "user", "content": prompt}])
        parsed = json.loads(resp["message"]["content"])
        action = str(parsed.get("action", "")).strip()
        if action in available_tools or action == "FINALIZE":
            return action
    except Exception:
        return None
    return None


def analyze_network_events(
    events: list[dict[str, Any]],
    organisation_id: str,
    source_id: str = "SRC-NET-INGEST",
) -> dict[str, Any]:
    """Run bounded 7-step Perception->Decision->Action->Observation->Reassessment->Finalize investigation."""
    now = datetime.now(timezone.utc)
    domains: list[str] = []
    dest_ips: list[str] = []
    src_ips: list[str] = []

    for ev in events:
        s_ip = str(ev.get("src_ip") or ev.get("source_ip") or "")
        d_ip = str(ev.get("dst_ip") or ev.get("destination_ip") or "")
        dom = str(ev.get("domain") or ev.get("query") or "").lower().strip()
        if s_ip:
            src_ips.append(s_ip)
        if d_ip:
            dest_ips.append(d_ip)
        if dom:
            domains.append(dom)

    # Bounded 7-step investigation loop
    tool_order = [
        "analyze_pcap",
        "analyze_dns",
        "analyze_ports",
        "detect_beaconing",
        "check_ip_reputation",
        "search_network_logs",
        "get_mitre_context",
    ]
    executed: list[str] = []
    trace: list[dict[str, Any]] = []
    anomalies: list[str] = []
    mitre_list: list[str] = []
    max_sev = "informational"

    def bump(sev: str) -> None:
        nonlocal max_sev
        order = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        if order.get(sev, 0) > order.get(max_sev, 0):
            max_sev = sev

    def _step_narrative(tool_name: str, obs: dict[str, Any]) -> tuple[str, dict[str, Any], str, str, str]:
        target_desc = dest_ips[0] if dest_ips else (domains[0] if domains else "supplied network events")
        host_desc = src_ips[0] if src_ips else "endpoint"
        if tool_name == "analyze_pcap":
            return (
                f"Observed {len(events)} flow/DNS metadata record(s) involving {host_desc} -> {target_desc}.",
                {"event_count": len(events)},
                "Establish baseline protocol and outbound byte volume from available metadata.",
                str(obs.get("summary", "")),
                "Metadata baseline captured; proceeding to DNS and port inspection (no raw packet decryption performed).",
            )
        if tool_name == "analyze_dns":
            hits = obs.get("findings", [])
            return (
                f"Inspecting {len(domains)} domain label(s) for suspicious TLDs or high-entropy DGA patterns.",
                {"domains": domains[:5]},
                "Check domain entropy and TLD risk before attributing C2 behavior.",
                "; ".join(hits) if hits else "No high-entropy or suspicious-TLD domains observed.",
                "Elevated risk due to suspicious domain characteristics." if hits else "DNS labels appear benign within local heuristics.",
            )
        if tool_name == "analyze_ports":
            hits = obs.get("findings", [])
            return (
                f"Evaluating destination ports ({obs.get('distinct_ports', [])}) for C2 ports or rapid probing.",
                {"distinct_ports": obs.get("distinct_ports", [])},
                "Distinguish standard web/service ports from C2 ports or SMB/multi-port scanning.",
                "; ".join(hits) if hits else "All observed destination ports are outside C2/probing signatures.",
                "Port anomaly or reconnaissance pattern detected; corroborating with beaconing check." if hits else "No suspicious port usage or port-scan burst detected.",
            )
        if tool_name == "detect_beaconing":
            hits = obs.get("details", [])
            return (
                f"Checking connection counts and intervals across {len(events)} event(s) for periodic C2 beacons.",
                {"event_count": len(events)},
                "Determine whether repeated connections follow a periodic beaconing cadence.",
                "; ".join(hits),
                "Periodic multi-connection pattern observed; requires host process corroboration." if obs.get("beacon_like") else "No periodic beaconing cadence detected.",
            )
        if tool_name == "check_ip_reputation":
            return (
                f"Checking whether threat-intel reputation is available for {len(dest_ips)} destination IP(s).",
                {"dest_ips": dest_ips[:5]},
                "Verify IP reputation only if a live threat-intelligence feed is configured.",
                str(obs.get("note", "")),
                "External IP reputation remains unverified (no live feed configured); do not treat absence as clean.",
            )
        if tool_name == "search_network_logs":
            hits = obs.get("large_transfers", [])
            return (
                f"Reviewing outbound byte transfers across {len(events)} flow(s) for potential exfiltration.",
                {"threshold_bytes": 50_000_000},
                "Flag unusually large outbound transfers (>50 MB) for exfiltration triage.",
                "; ".join(hits) if hits else "No large outbound transfers exceeding 50 MB threshold.",
                "Large outbound volume flagged for correlation." if hits else "Outbound transfer volume within normal threshold.",
            )
        techs = obs.get("techniques", [])
        return (
            f"Synthesizing {len(anomalies)} observed network anomaly(ies) into MITRE ATT&CK context.",
            {"anomaly_count": len(anomalies)},
            "Map only directly supported network behaviors to MITRE ATT&CK techniques.",
            "; ".join(techs) if techs else "No MITRE ATT&CK techniques triggered.",
            "Investigation ready to finalize with bounded confidence and explicit uncertainty.",
        )

    mode = "deterministic"
    port_scan_flagged = False
    for step_idx in range(1, MAX_STEPS + 1):
        unused = [t for t in tool_order if t not in executed]
        if not unused:
            break
        ollama_choice = _try_ollama_decision(f"anomalies={len(anomalies)}, steps={step_idx}", unused)
        if ollama_choice == "FINALIZE":
            break
        if ollama_choice:
            mode = "ollama_llama3.2"
            tool_name = ollama_choice
        else:
            tool_name = unused[0]

        executed.append(tool_name)
        if tool_name == "analyze_pcap":
            obs = _tool_analyze_pcap(events)
        elif tool_name == "analyze_dns":
            obs = _tool_analyze_dns(events)
            for f in obs["findings"]:
                anomalies.append(f)
                bump("high" if "High-entropy" in f else "medium")
        elif tool_name == "analyze_ports":
            obs = _tool_analyze_ports(events)
            if obs.get("port_scan_detected"):
                port_scan_flagged = True
            for f in obs["findings"]:
                anomalies.append(f)
                bump("high")
        elif tool_name == "detect_beaconing":
            obs = _tool_detect_beaconing(events)
            if obs["beacon_like"]:
                anomalies.extend(obs["details"])
                bump("high")
        elif tool_name == "check_ip_reputation":
            obs = _tool_check_ip_reputation(events)
            for f in obs["flagged_ips"]:
                anomalies.append(f)
                bump("medium")
        elif tool_name == "search_network_logs":
            obs = _tool_search_network_logs(events)
            for f in obs["large_transfers"]:
                anomalies.append(f)
                bump("medium")
        elif tool_name == "get_mitre_context":
            obs = _tool_get_mitre_context(
                has_ports=any("port" in a.lower() or "probing" in a.lower() for a in anomalies),
                has_dns_or_beacon=any("tld" in a.lower() or "entropy" in a.lower() or "periodic" in a.lower() for a in anomalies),
                has_exfil=any("transfer" in a.lower() for a in anomalies),
            )
            mitre_list = obs["techniques"]
        else:
            obs = {}

        p_text, args, d_reason, obs_text, reassess = _step_narrative(tool_name, obs)
        trace.append(
            {
                "step": step_idx,
                "stage": "Perception -> Decision -> Action -> Observation -> Reassessment",
                "tool": tool_name,
                "args": args,
                "perception_text": p_text,
                "decision_reason": d_reason,
                "observation": obs,
                "observation_text": obs_text,
                "reassessment": reassess,
            }
        )

    related_hosts = _tool_find_related_hosts(events)
    corroboration = _tool_request_log_agent_investigation(anomalies)
    unique_anomalies = list(dict.fromkeys(anomalies))

    finding_id = f"N-{uuid.uuid4().hex[:6].upper()}"
    evidence_id = f"EVID-{uuid.uuid4().hex[:6].upper()}"

    finding = FindingSchema(
        finding_id=finding_id,
        evidence_id=evidence_id,
        agent_name="network_security",
        organisation_id=organisation_id,
        source_id=source_id,
        finding_type="network_anomaly" if unique_anomalies else "network_flow_inspected",
        severity=max_sev,
        confidence="high" if unique_anomalies else "medium",
        confidence_method="bounded_7step_network_investigation",
        event_time=now,
        observed_at=now,
        title=f"Network analysis: {len(events)} flow/DNS event(s)",
        summary="; ".join(unique_anomalies) if unique_anomalies else "No suspicious patterns detected in the supplied metadata.",
        raw_excerpt=f"Events={len(events)} Domains={domains[:5]} DestIPs={dest_ips[:5]} Mode={mode}",
        entities={
            "ip": dest_ips[0] if dest_ips else (src_ips[0] if src_ips else None),
            "source_ip": src_ips[0] if src_ips else None,
            "domain": domains[0] if domains else None,
        },
        limitations=[
            "Encrypted TLS payload content not inspected; metadata-only analysis.",
            "No live threat-intelligence provider configured; IP reputation was not assessed.",
        ],
        method=f"network_7step_investigation_{mode}",
    )

    has_c2_signal = any(
        "tld" in a.lower() or "entropy" in a.lower() or "c2-associated port" in a.lower() for a in unique_anomalies
    )
    if port_scan_flagged and not has_c2_signal:
        threat_type = "Possible Port Reconnaissance"
    elif unique_anomalies:
        threat_type = "Possible C2 / Suspicious Network Activity"
    else:
        threat_type = "Benign Network Activity"

    confidence_pct = 82 if (len(unique_anomalies) >= 2) else (68 if unique_anomalies else 55)
    summary_text = (
        f"{threat_type}: {'; '.join(unique_anomalies)}"
        if unique_anomalies
        else "No suspicious network patterns detected in the supplied metadata."
    )
    inference_text = (
        "Metadata indicates potential adversarial network activity; endpoint process correlation is required to confirm compromise."
        if unique_anomalies
        else "Traffic metadata aligns with benign baseline activity within observed host telemetry."
    )

    soc_report = {
        "threat_type": threat_type,
        "severity": max_sev.upper(),
        "confidence": confidence_pct,
        "summary": summary_text,
        "affected_host": src_ips[0] if src_ips else "unknown",
        "suspicious_destination": dest_ips[0] if dest_ips else (domains[0] if domains else "none"),
        "observed_facts": unique_anomalies,
        "correlated_evidence": related_hosts["internal_hosts"],
        "related_internal_hosts": related_hosts["internal_hosts"],
        "inference": inference_text,
        "mitre_context": mitre_list,
        "recommended_next_step": corroboration["reason"],
        "remaining_uncertainty": [
            "Encrypted TLS payload content is not inspected in metadata mode.",
            "Requires endpoint process/log corroboration to confirm compromise.",
        ],
        "investigation_mode": mode,
        "steps_executed": len(trace),
        "max_steps": MAX_STEPS,
    }

    return {
        "finding": finding,
        "anomalies": unique_anomalies,
        "events_analysed": len(events),
        "investigation_trace": trace,
        "soc_report": soc_report,
    }
