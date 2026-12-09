"""Module 6: Scenario Replay (S01-S10) & Controlled Fault-Injection Evaluation Engine."""
from __future__ import annotations

import copy
import json
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.agents.email_agent.analyzer import analyze_email
from app.agents.file_agent.analyzer import analyze_file
from app.agents.log_agent.analyzer import analyze_log_events
from app.agents.network_agent.analyzer import analyze_network_events
from app.coordinator.confidence_engine import evaluate_evidence_reliability_and_conflicts
from app.coordinator.correlation import persist_finding_and_correlate
from app.coordinator.gap_detector import detect_evidence_gaps
from app.coordinator.hypothesis_engine import generate_and_rank_hypotheses
from app.coordinator.relationship_validator import validate_investigation_relationships
from app.models.db_models import (
    CollectorHealthRecord,
    EvidenceRecord,
    InvestigationEvaluationRecord,
    InvestigationRecord,
)

FAULT_TYPES = {
    "none",
    "collector_outage",
    "missing_events",
    "delayed_events",
    "duplicate_events",
    "timestamp_skew",
    "missing_identifiers",
    "contradictory_observations",
}

SCENARIOS: dict[str, dict[str, Any]] = {
    "S01": {
        "scenario_id": "S01",
        "title": "Full 4-Agent Phishing + Attachment + C2 + Execution",
        "expected_malicious": True,
        "expected_agents": ["email_security", "file_security", "network_security", "log_analysis"],
        "events": [
            ("email", {"sender": "billing@spoofed-vendor.xyz", "recipient": "alice@acme-sme.local", "subject": "URGENT wire transfer", "body": "Verify at https://s01-c2-test.xyz/login", "auth_results_header": "spf=fail dkim=fail dmarc=fail"}),
            ("file", {"filename": "s01_invoice.pdf", "content": b"%PDF-1.4\n/OpenAction /JavaScript\nhttps://s01-c2-test.xyz/stage2", "user": "alice@acme-sme.local"}),
            ("network", {"events": [{"src_ip": "10.20.4.12", "dst_ip": "185.220.101.7", "dst_port": 4444, "domain": "s01-c2-test.xyz", "connections": 12, "interval_seconds": 300}]}),
            ("log", {"events": [{"user": "alice@acme-sme.local", "device": "PC-S01", "parent_process": "winword.exe", "process": "powershell.exe", "command_line": "powershell -EncodedCommand SQBFAFgA"}]}),
        ],
    },
    "S02": {
        "scenario_id": "S02",
        "title": "Suspicious Email + Attachment Without Endpoint Execution",
        "expected_malicious": True,
        "expected_agents": ["email_security", "file_security"],
        "events": [
            ("email", {"sender": "hr@fake-portal.xyz", "recipient": "bob@acme-sme.local", "subject": "URGENT password reset", "body": "Reset at https://s02-phish.xyz/reset", "auth_results_header": "spf=fail dkim=fail dmarc=fail"}),
            ("file", {"filename": "s02_policy.pdf", "content": b"%PDF-1.4\n/JavaScript\nhttps://s02-phish.xyz/doc", "user": "bob@acme-sme.local"}),
        ],
    },
    "S03": {
        "scenario_id": "S03",
        "title": "Endpoint + Network C2 Without Email Evidence",
        "expected_malicious": True,
        "expected_agents": ["network_security", "log_analysis"],
        "events": [
            ("network", {"events": [{"src_ip": "10.20.4.30", "dst_ip": "185.220.101.44", "dst_port": 4444, "domain": "s03-beacon.xyz", "connections": 10, "interval_seconds": 120}]}),
            ("log", {"events": [{"user": "carol@acme-sme.local", "device": "PC-S03", "parent_process": "winword.exe", "process": "powershell.exe", "command_line": "powershell -enc SQBFAFgA"}]}),
        ],
    },
    "S04": {
        "scenario_id": "S04",
        "title": "Benign Email + Benign Text Attachment",
        "expected_malicious": False,
        "expected_agents": ["email_security", "file_security"],
        "events": [
            ("email", {"sender": "team@acme-sme.local", "recipient": "alice@acme-sme.local", "subject": "Weekly agenda", "body": "Agenda attached for Friday standup.", "auth_results_header": "spf=pass dkim=pass dmarc=pass"}),
            ("file", {"filename": "agenda.txt", "content": b"1. Project review\n2. Action items", "user": "alice@acme-sme.local"}),
        ],
    },
    "S05": {
        "scenario_id": "S05",
        "title": "Suspicious Email With Endpoint Collector Unavailable",
        "expected_malicious": True,
        "expected_agents": ["email_security"],
        "offline_collector": "windows_event_collector",
        "events": [
            ("email", {"sender": "cfo@spoof-exec.xyz", "recipient": "dave@acme-sme.local", "subject": "Confidential wire transfer", "body": "Verify at https://s05-wire.xyz/pay", "auth_results_header": "spf=fail dkim=fail dmarc=fail"}),
        ],
    },
    "S06": {
        "scenario_id": "S06",
        "title": "Suspicious Host Activity With Network Telemetry Unavailable",
        "expected_malicious": True,
        "expected_agents": ["log_analysis"],
        "offline_collector": "host_network_snapshot",
        "events": [
            ("log", {"events": [{"user": "eve@acme-sme.local", "device": "PC-S06", "parent_process": "excel.exe", "process": "powershell.exe", "command_line": "powershell -EncodedCommand AAAA"}]}),
        ],
    },
    "S07": {
        "scenario_id": "S07",
        "title": "Benign Admin Activity Resembling Suspicious Behaviour",
        "expected_malicious": False,
        "expected_agents": ["network_security", "log_analysis"],
        "events": [
            ("network", {"events": [{"src_ip": "10.20.4.5", "dst_ip": "140.82.121.4", "dst_port": 443, "domain": "github.com"}]}),
            ("log", {"events": [{"user": "admin@acme-sme.local", "device": "PC-ADMIN", "parent_process": "explorer.exe", "process": "wt.exe", "command_line": "git status"}]}),
        ],
    },
    "S08": {
        "scenario_id": "S08",
        "title": "Delayed Endpoint Events (+45m Arrival)",
        "expected_malicious": True,
        "expected_agents": ["email_security", "log_analysis"],
        "events": [
            ("email", {"sender": "alerts@phish-s08.xyz", "recipient": "frank@acme-sme.local", "subject": "URGENT password expiry", "body": "Login at https://s08-login.xyz/auth", "auth_results_header": "spf=fail dkim=fail dmarc=fail"}),
            ("log", {"events": [{"user": "frank@acme-sme.local", "device": "PC-S08", "parent_process": "outlook.exe", "process": "powershell.exe", "command_line": "powershell -enc SQBFAFgA"}]}),
        ],
    },
    "S09": {
        "scenario_id": "S09",
        "title": "Duplicate File Evidence Records",
        "expected_malicious": True,
        "expected_agents": ["file_security"],
        "events": [
            ("file", {"filename": "dup_payload.pdf", "content": b"MZ\x90\x00duplicate-pe", "user": "grace@acme-sme.local"}),
            ("file", {"filename": "dup_payload.pdf", "content": b"MZ\x90\x00duplicate-pe", "user": "grace@acme-sme.local"}),
        ],
    },
    "S10": {
        "scenario_id": "S10",
        "title": "Contradictory File Hashes Across Sources",
        "expected_malicious": True,
        "expected_agents": ["file_security"],
        "events": [
            ("file", {"filename": "conflict_doc.pdf", "content": b"MZ\x90\x00variant-A", "user": "heidi@acme-sme.local"}),
            ("file", {"filename": "conflict_doc.pdf", "content": b"%PDF-1.4\n/OpenAction /JavaScript\nvariant-B", "user": "heidi@acme-sme.local"}),
        ],
    },
}


def list_scenarios() -> list[dict[str, Any]]:
    return [
        {
            "scenario_id": s["scenario_id"],
            "title": s["title"],
            "expected_malicious": s["expected_malicious"],
            "expected_agents": s["expected_agents"],
            "event_count": len(s["events"]),
        }
        for s in SCENARIOS.values()
    ]


def replay_scenario(
    db: Session,
    scenario_id: str,
    organisation_id: str,
    fault_type: str = "none",
) -> dict[str, Any]:
    """Replay a labelled scenario with optional fault injection without mutating original ground truth."""
    if scenario_id not in SCENARIOS:
        raise ValueError(f"Unknown scenario '{scenario_id}'")
    if fault_type not in FAULT_TYPES:
        raise ValueError(f"Unsupported fault_type '{fault_type}'")

    base_scenario = copy.deepcopy(SCENARIOS[scenario_id])
    events = list(base_scenario["events"])

    # Controlled non-destructive fault injection on the test variant
    if fault_type == "missing_events" and len(events) > 1:
        events = events[:1]
    elif fault_type == "duplicate_events" and events:
        events.append(copy.deepcopy(events[0]))
    elif fault_type == "contradictory_observations":
        events.append(("file", {"filename": "s01_invoice.pdf", "content": b"MZ\x90\x00contradictory-hash", "user": "alice@acme-sme.local"}))
    elif fault_type == "missing_identifiers":
        for kind, payload in events:
            if isinstance(payload, dict):
                payload.pop("recipient", None)
                payload.pop("user", None)

    inv_id = f"INV-REPLAY-{uuid.uuid4().hex[:6].upper()}"
    inv = InvestigationRecord(
        investigation_id=inv_id,
        organisation_id=organisation_id,
        title=f"[REPLAY {scenario_id}] {base_scenario['title']} (fault={fault_type})",
        status="IN_PROGRESS",
        analysis_verdict="in_progress",
        initial_event_type="scenario_replay",
        summary=f"Scenario replay {scenario_id} with fault={fault_type}",
    )
    db.add(inv)
    db.commit()

    if fault_type == "collector_outage" or base_scenario.get("offline_collector"):
        cid = base_scenario.get("offline_collector") or "windows_event_collector"
        col = (
            db.query(CollectorHealthRecord)
            .filter(CollectorHealthRecord.organisation_id == organisation_id, CollectorHealthRecord.collector_id.like(f"%{cid}%"))
            .first()
        )
        if col:
            col.health_state = "offline"
            col.running = False
            db.commit()

    t_start = time.monotonic()
    produced_findings: list[dict[str, Any]] = []
    for idx, (kind, payload) in enumerate(events):
        if kind == "email":
            res = analyze_email(organisation_id=organisation_id, source_id=f"REPLAY-{scenario_id}", **payload)
        elif kind == "file":
            res = analyze_file(
                filename=payload["filename"],
                content=payload["content"],
                organisation_id=organisation_id,
                source_id=f"REPLAY-{scenario_id}",
            )
            if payload.get("user"):
                res["finding"].entities["user"] = payload["user"]
        elif kind == "network":
            res = analyze_network_events(events=payload["events"], organisation_id=organisation_id, source_id=f"REPLAY-{scenario_id}")
        else:
            res = analyze_log_events(events=payload["events"], organisation_id=organisation_id, source_id=f"REPLAY-{scenario_id}")

        finding = res["finding"]
        if fault_type == "timestamp_skew" and idx > 0:
            finding.event_time = finding.event_time - timedelta(minutes=25)
        elif fault_type == "delayed_events" and idx > 0:
            finding.event_time = finding.event_time + timedelta(minutes=45)

        ev_row = persist_finding_and_correlate(db, finding)
        ev_row.investigation_id = inv_id
        if not inv.incident_id and ev_row.incident_id:
            inv.incident_id = ev_row.incident_id
        produced_findings.append(finding.model_dump())

    db.commit()

    # Run Modules 1-4 on the replayed investigation
    rels = validate_investigation_relationships(db, inv_id, organisation_id)
    conf = evaluate_evidence_reliability_and_conflicts(db, inv_id, organisation_id)
    gaps = detect_evidence_gaps(db, inv_id, organisation_id)
    hyps = generate_and_rank_hypotheses(db, inv_id, organisation_id)

    latency_ms = round((time.monotonic() - t_start) * 1000, 2)
    observed_agents = sorted({f["agent_name"] for f in produced_findings})
    expected_agents = base_scenario["expected_agents"]
    completeness = round(len(set(observed_agents) & set(expected_agents)) / max(1, len(expected_agents)), 3)

    predicted_malicious = any(f["severity"] in ("medium", "high", "critical") for f in produced_findings)
    expected_malicious = base_scenario["expected_malicious"]
    tp = 1 if (expected_malicious and predicted_malicious) else 0
    fp = 1 if (not expected_malicious and predicted_malicious) else 0
    fn = 1 if (expected_malicious and not predicted_malicious) else 0
    tn = 1 if (not expected_malicious and not predicted_malicious) else 0

    validated_rels = [r for r in rels if r["validation_status"] == "VALIDATED"]
    rel_precision = round(len(validated_rels) / len(rels), 3) if rels else 1.0
    unresolved_gaps = [g for g in gaps if g["resolution_status"] != "resolved"]

    metrics = {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": 1.0 if (tp + fp) == 0 else round(tp / (tp + fp), 3),
        "recall": 1.0 if (tp + fn) == 0 else round(tp / (tp + fn), 3),
        "attack_chain_completeness": completeness,
        "relationship_precision": rel_precision,
        "relationships_total": len(rels),
        "relationships_validated": len(validated_rels),
        "conflicts_detected": conf["conflict_count"],
        "unresolved_gaps": len(unresolved_gaps),
        "latency_ms": latency_ms,
        "task_count": len(produced_findings),
        "data_origin": "SCENARIO_REPLAY",
    }

    eval_id = f"EVAL-{uuid.uuid4().hex[:8].upper()}"
    db.add(
        InvestigationEvaluationRecord(
            eval_id=eval_id,
            organisation_id=organisation_id,
            scenario_id=scenario_id,
            variant_name=f"eri_x_{fault_type}",
            fault_profile_json=json.dumps({"fault_type": fault_type}),
            metrics_json=json.dumps(metrics),
            investigation_id=inv_id,
        )
    )
    inv.status = "COMPLETED"
    inv.analysis_verdict = "malicious" if predicted_malicious else "benign"
    db.commit()

    return {
        "eval_id": eval_id,
        "scenario_id": scenario_id,
        "fault_type": fault_type,
        "investigation_id": inv_id,
        "incident_id": inv.incident_id,
        "metrics": metrics,
        "top_hypothesis": hyps[0] if hyps else None,
        "conflicts": conf["conflicts"],
        "gaps": unresolved_gaps,
    }
