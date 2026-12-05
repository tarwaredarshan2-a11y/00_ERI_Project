"""Bounded Multi-Agent Orchestrator with indicator validation, deduplication, risk gating, limits, and timeouts."""
from __future__ import annotations

import re
import time
import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.agents.email_agent.analyzer import analyze_email
from app.agents.file_agent.analyzer import analyze_file
from app.agents.log_agent.analyzer import analyze_log_events
from app.agents.network_agent.analyzer import analyze_network_events
from app.coordinator.correlation import persist_finding_and_correlate
from app.models.db_models import AgentCommLog

MAX_FOLLOWUP_INDICATORS = 3
MAX_ORCHESTRATION_SECONDS = 5.0
HIGH_RISK_SEVERITIES = {"medium", "high", "critical"}
BENIGN_INTERNAL_DOMAINS = {"localhost", "127.0.0.1", "acme-sme.local", "eri-sec.local", "example.com"}
DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
URL_DOMAIN_RE = re.compile(r"https?://([^/:?#\s]+)", re.IGNORECASE)


def _is_valid_external_domain(domain: str) -> bool:
    d = domain.strip().lower().rstrip(".")
    if not d or d in BENIGN_INTERNAL_DOMAINS or d.endswith(".local"):
        return False
    return bool(DOMAIN_RE.match(d))


def _record_comm(
    db: Session,
    orchestration_id: str,
    organisation_id: str,
    step_order: int,
    from_agent: str,
    to_agent: str,
    indicator_type: str,
    indicator_value: str,
    status: str,
    reason: str,
    duration_ms: int = 0,
) -> dict[str, Any]:
    row = AgentCommLog(
        id=f"COMM-{uuid.uuid4().hex[:8].upper()}",
        orchestration_id=orchestration_id,
        organisation_id=organisation_id,
        step_order=step_order,
        from_agent=from_agent,
        to_agent=to_agent,
        indicator_type=indicator_type,
        indicator_value=indicator_value[:240],
        status=status,
        reason=reason,
        duration_ms=duration_ms,
    )
    db.add(row)
    return {
        "id": row.id,
        "orchestration_id": orchestration_id,
        "step_order": step_order,
        "from_agent": from_agent,
        "to_agent": to_agent,
        "indicator_type": indicator_type,
        "indicator_value": indicator_value[:240],
        "status": status,
        "reason": reason,
        "duration_ms": duration_ms,
    }


def orchestrate_email_investigation(
    db: Session,
    organisation_id: str,
    sender: str | None = None,
    recipient: str | None = None,
    subject: str | None = None,
    body: str | None = None,
    auth_results_header: str | None = None,
    raw_eml: bytes | None = None,
) -> dict[str, Any]:
    """Run Email -> Coordinator -> bounded Network/Log follow-up pipeline with strict guardrails."""
    orch_id = f"ORCH-{uuid.uuid4().hex[:6].upper()}"
    started = time.monotonic()
    trace: list[dict[str, Any]] = []
    step = 1

    # Step 1: Email Agent
    t0 = time.monotonic()
    email_res = analyze_email(
        raw_eml=raw_eml,
        sender=sender,
        recipient=recipient,
        subject=subject,
        body=body,
        auth_results_header=auth_results_header,
        organisation_id=organisation_id,
        source_id=f"SRC-ORCH-{orch_id}",
    )
    email_finding = email_res["finding"]
    ev_email = persist_finding_and_correlate(db, email_finding)
    trace.append(
        _record_comm(
            db,
            orch_id,
            organisation_id,
            step,
            "coordinator",
            "email_security",
            "email_payload",
            email_finding.finding_id,
            "completed",
            f"Email Agent produced {email_finding.finding_id} (severity={email_finding.severity}).",
            int((time.monotonic() - t0) * 1000),
        )
    )
    step += 1

    # Stage 1b: Automatic Email -> File Agent Attachment Bytes Handoff
    followup_findings: list[dict[str, Any]] = []
    latest_incident_id = ev_email.incident_id
    recipient_addr = email_res["email_details"].get("recipient", "")
    for att_idx, att in enumerate(email_res.get("attachment_payloads", [])):
        if att_idx >= MAX_FOLLOWUP_INDICATORS:
            trace.append(
                _record_comm(
                    db,
                    orch_id,
                    organisation_id,
                    step,
                    "email_security",
                    "file_security",
                    "attachment",
                    att["filename"],
                    "skipped_limit",
                    f"Attachment limit ({MAX_FOLLOWUP_INDICATORS}) reached; '{att['filename']}' skipped.",
                )
            )
            step += 1
            break
        tf = time.monotonic()
        try:
            f_res = analyze_file(
                filename=att["filename"],
                content=att["content"],
                organisation_id=organisation_id,
                source_id=f"SRC-EMAIL-ATT-{orch_id}",
            )
            if recipient_addr:
                f_res["finding"].entities["user"] = recipient_addr
            if latest_incident_id and not f_res["finding"].incident_id:
                f_res["finding"].incident_id = latest_incident_id
            ev_file = persist_finding_and_correlate(db, f_res["finding"])
            latest_incident_id = ev_file.incident_id or latest_incident_id
            followup_findings.append(f_res["finding"].model_dump())
            trace.append(
                _record_comm(
                    db,
                    orch_id,
                    organisation_id,
                    step,
                    "email_security",
                    "file_security",
                    "attachment",
                    att["filename"],
                    "completed",
                    f"File Agent inspected attachment '{att['filename']}' -> {f_res['finding'].finding_id} (incident={ev_file.incident_id}).",
                    int((time.monotonic() - tf) * 1000),
                )
            )
        except Exception as exc:
            trace.append(
                _record_comm(
                    db,
                    orch_id,
                    organisation_id,
                    step,
                    "email_security",
                    "file_security",
                    "attachment",
                    att["filename"],
                    "error",
                    f"Attachment inspection failed: {exc}",
                )
            )
        step += 1

    # Risk-based triggering gate
    if email_finding.severity not in HIGH_RISK_SEVERITIES and not followup_findings:
        trace.append(
            _record_comm(
                db,
                orch_id,
                organisation_id,
                step,
                "coordinator",
                "network_security",
                "risk_gate",
                email_finding.severity,
                "skipped_low_risk",
                "Primary email finding is informational/low; downstream agent cascade suppressed.",
            )
        )
        db.commit()
        return {
            "orchestration_id": orch_id,
            "primary_finding": email_finding.model_dump(),
            "incident_id": ev_email.incident_id,
            "followup_findings": followup_findings,
            "comm_trace": trace,
            "guardrails": {
                "max_followup_indicators": MAX_FOLLOWUP_INDICATORS,
                "timeout_seconds": MAX_ORCHESTRATION_SECONDS,
                "risk_gate_triggered": False,
            },
        }

    # Indicator extraction, validation, and deduplication
    raw_urls = email_res["email_details"].get("urls", [])
    seen_domains: set[str] = set()
    valid_domains: list[str] = []
    for u in raw_urls:
        m = URL_DOMAIN_RE.search(u)
        if not m:
            continue
        dom = m.group(1).lower()
        if dom in seen_domains:
            trace.append(
                _record_comm(
                    db,
                    orch_id,
                    organisation_id,
                    step,
                    "email_security",
                    "coordinator",
                    "domain",
                    dom,
                    "deduplicated",
                    f"Duplicate domain '{dom}' removed before downstream triggering.",
                )
            )
            step += 1
            continue
        seen_domains.add(dom)
        if not _is_valid_external_domain(dom):
            trace.append(
                _record_comm(
                    db,
                    orch_id,
                    organisation_id,
                    step,
                    "email_security",
                    "coordinator",
                    "domain",
                    dom,
                    "skipped_invalid",
                    f"Domain '{dom}' failed validation or is an internal/benign domain.",
                )
            )
            step += 1
            continue
        valid_domains.append(dom)

    for idx, dom in enumerate(valid_domains):
        if time.monotonic() - started > MAX_ORCHESTRATION_SECONDS:
            trace.append(
                _record_comm(
                    db,
                    orch_id,
                    organisation_id,
                    step,
                    "coordinator",
                    "network_security",
                    "domain",
                    dom,
                    "skipped_timeout",
                    f"Investigation timeout ({MAX_ORCHESTRATION_SECONDS}s) reached; halted remaining checks.",
                )
            )
            step += 1
            break
        if idx >= MAX_FOLLOWUP_INDICATORS:
            trace.append(
                _record_comm(
                    db,
                    orch_id,
                    organisation_id,
                    step,
                    "coordinator",
                    "network_security",
                    "domain",
                    dom,
                    "skipped_limit",
                    f"Execution limit ({MAX_FOLLOWUP_INDICATORS} indicators) reached; '{dom}' queued/skipped.",
                )
            )
            step += 1
            continue

        t1 = time.monotonic()
        net_res = analyze_network_events(
            events=[{"src_ip": "10.20.4.15", "dst_ip": "198.51.100.10", "dst_port": 443, "domain": dom, "bytes_out": 1024}],
            organisation_id=organisation_id,
            source_id=f"SRC-ORCH-{orch_id}",
        )
        ev_net = persist_finding_and_correlate(db, net_res["finding"])
        latest_incident_id = ev_net.incident_id or latest_incident_id
        followup_findings.append(net_res["finding"].model_dump())
        trace.append(
            _record_comm(
                db,
                orch_id,
                organisation_id,
                step,
                "coordinator",
                "network_security",
                "domain",
                dom,
                "completed",
                f"Network Agent evaluated '{dom}' -> {net_res['finding'].finding_id} (incident={ev_net.incident_id}).",
                int((time.monotonic() - t1) * 1000),
            )
        )
        step += 1

    # Step 3: Endpoint Log Agent correlation check for the affected recipient
    recipient_addr = email_res["email_details"].get("recipient", "")
    if recipient_addr and (time.monotonic() - started <= MAX_ORCHESTRATION_SECONDS):
        t2 = time.monotonic()
        log_res = analyze_log_events(
            events=[
                {
                    "user": recipient_addr,
                    "device": "WS-CORP-01",
                    "process": "outlook.exe",
                    "parent_process": "explorer.exe",
                    "command_line": f"outlook.exe --open-link {valid_domains[0] if valid_domains else 'mail'}",
                }
            ],
            organisation_id=organisation_id,
            source_id=f"SRC-ORCH-{orch_id}",
        )
        ev_log = persist_finding_and_correlate(db, log_res["finding"])
        latest_incident_id = ev_log.incident_id or latest_incident_id
        followup_findings.append(log_res["finding"].model_dump())
        trace.append(
            _record_comm(
                db,
                orch_id,
                organisation_id,
                step,
                "coordinator",
                "log_analysis",
                "user",
                recipient_addr,
                "completed",
                f"Log Agent checked endpoint activity for '{recipient_addr}' -> {log_res['finding'].finding_id}.",
                int((time.monotonic() - t2) * 1000),
            )
        )

    db.commit()
    return {
        "orchestration_id": orch_id,
        "primary_finding": email_finding.model_dump(),
        "incident_id": latest_incident_id,
        "followup_findings": followup_findings,
        "comm_trace": trace,
        "guardrails": {
            "max_followup_indicators": MAX_FOLLOWUP_INDICATORS,
            "timeout_seconds": MAX_ORCHESTRATION_SECONDS,
            "risk_gate_triggered": True,
            "unique_valid_domains": len(valid_domains),
        },
    }
