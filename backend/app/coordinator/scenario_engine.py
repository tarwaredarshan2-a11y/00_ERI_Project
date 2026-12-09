from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.agents.base import AgentContext
from app.agents.registry import DEFAULT_AGENT_REGISTRY
from app.coordinator.confidence_engine import evaluate_evidence_reliability_and_conflicts
from app.coordinator.gap_detector import detect_evidence_gaps
from app.coordinator.hypothesis_engine import generate_and_rank_hypotheses
from app.coordinator.relationship_validator import validate_investigation_relationships
from app.models.db_models import (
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
        "name": "Phishing attachment executed on endpoint",
        "expected_malicious": True,
        "expected_relationships": [
            ("email_security", "file_security", "HASH_MATCH"),
            ("email_security", "file_security", "ATTACHED_TO"),
            ("email_security", "network_security", "CONNECTED_TO"),
            ("file_security", "network_security", "OBSERVED_ON"),
            ("file_security", "log_analysis", "HASH_MATCH"),
        ],
        "email": {
            "sender": "billing@paypa1-verify.xyz",
            "recipient": "finance@acme.local",
            "subject": "Urgent Invoice Overdue",
            "body": "Open invoice_payload.exe from https://paypa1-verify.xyz/dl",
            "urls": ["https://paypa1-verify.xyz/dl"],
            "attachment_names": ["invoice_payload.exe"],
            "attachment_hashes": ["a" * 64],
            "spf": "fail",
            "dkim": "fail",
            "dmarc": "fail",
        },
        "file": {
            "filename": "invoice_payload.exe",
            "sha256": "a" * 64,
            "file_size": 45000,
            "entropy": 7.6,
            "is_executable": True,
            "magic_mismatch": False,
        },
        "network": {
            "source_ip": "10.0.1.24",
            "destination_ip": "185.220.101.7",
            "domain": "paypa1-verify.xyz",
            "port": 443,
            "protocol": "TCP",
            "connection_count": 12,
            "process_name": "invoice_payload.exe",
            "pid": 4412,
        },
        "log": {
            "hostname": "PC-FIN-04",
            "username": "finance",
            "events": [
                {
                    "event_id": 4688,
                    "process_name": "invoice_payload.exe",
                    "parent_process": "outlook.exe",
                    "pid": 4412,
                    "command_line": "C:\\Users\\finance\\Downloads\\invoice_payload.exe -silent",
                    "sha256": "a" * 64,
                }
            ],
        },
    },
    "S02": {
        "name": "Benign newsletter with clean PDF",
        "expected_malicious": False,
        "expected_relationships": [
            ("email_security", "file_security", "ATTACHED_TO"),
        ],
        "email": {
            "sender": "digest@github.com",
            "recipient": "dev@acme.local",
            "subject": "Weekly Engineering Digest",
            "body": "Read the release notes attached.",
            "urls": ["https://github.com/releases"],
            "attachment_names": ["digest.pdf"],
            "attachment_hashes": ["b" * 64],
            "spf": "pass",
            "dkim": "pass",
            "dmarc": "pass",
        },
        "file": {
            "filename": "digest.pdf",
            "sha256": "b" * 64,
            "file_size": 12000,
            "entropy": 4.2,
            "is_executable": False,
            "magic_mismatch": False,
        },
    },
    "S03": {
        "name": "Suspicious USB executable drop (non-email)",
        "expected_malicious": True,
        "expected_relationships": [
            ("file_security", "log_analysis", "EXECUTED_BY"),
        ],
        "file": {
            "filename": "Salary_2026.pdf.exe",
            "sha256": "c" * 64,
            "file_size": 88000,
            "entropy": 7.8,
            "is_executable": True,
            "magic_mismatch": True,
        },
        "log": {
            "hostname": "PC-HR-02",
            "username": "hr_lead",
            "events": [
                {
                    "event_id": 4688,
                    "process_name": "Salary_2026.pdf.exe",
                    "parent_process": "explorer.exe",
                    "pid": 5120,
                    "command_line": "E:\\Salary_2026.pdf.exe",
                    "sha256": "c" * 64,
                }
            ],
        },
    },
    "S04": {
        "name": "Periodic C2 beaconing over TLS",
        "expected_malicious": True,
        "expected_relationships": [
            ("network_security", "log_analysis", "CONNECTED_TO"),
        ],
        "network": {
            "source_ip": "10.0.2.15",
            "destination_ip": "185.220.101.7",
            "domain": "c2-update.xyz",
            "port": 443,
            "protocol": "TLS",
            "connection_count": 24,
            "beacon_interval_seconds": 300,
            "jitter": 0.04,
            "process_name": "powershell.exe",
            "pid": 6120,
        },
        "log": {
            "hostname": "WS-ENG-11",
            "username": "eng_user",
            "events": [
                {
                    "event_id": 3,
                    "process_name": "powershell.exe",
                    "pid": 6120,
                    "destination_ip": "185.220.101.7",
                    "command_line": "powershell -enc SQBFAFgA",
                }
            ],
        },
    },
    "S05": {
        "name": "Credential harvesting link without attachment",
        "expected_malicious": True,
        "expected_relationships": [],
        "email": {
            "sender": "security@micros0ft-sso.xyz",
            "recipient": "admin@acme.local",
            "subject": "Password Reset Required Immediately",
            "body": "Verify your MFA token at https://micros0ft-sso.xyz/login",
            "urls": ["https://micros0ft-sso.xyz/login"],
            "spf": "fail",
            "dkim": "none",
            "dmarc": "fail",
        },
        "network": {
            "source_ip": "10.0.1.10",
            "destination_ip": "198.51.100.44",
            "domain": "micros0ft-sso.xyz",
            "port": 443,
            "protocol": "TCP",
            "connection_count": 3,
        },
    },
    "S06": {
        "name": "Double-extension invoice lure with PowerShell spawn",
        "expected_malicious": True,
        "expected_relationships": [
            ("email_security", "file_security", "ATTACHED_TO"),
            ("file_security", "log_analysis", "EXECUTED_BY"),
        ],
        "email": {
            "sender": "vendor@invoices-check.top",
            "recipient": "ap@acme.local",
            "subject": "PO-9941 Payment Receipt",
            "body": "See attached receipt.",
            "attachment_names": ["PO-9941.pdf.exe"],
            "attachment_hashes": ["d" * 64],
            "spf": "softfail",
            "dkim": "fail",
            "dmarc": "fail",
        },
        "file": {
            "filename": "PO-9941.pdf.exe",
            "sha256": "d" * 64,
            "file_size": 91000,
            "entropy": 7.5,
            "is_executable": True,
            "magic_mismatch": True,
        },
        "log": {
            "hostname": "PC-AP-01",
            "username": "ap",
            "events": [
                {
                    "event_id": 4688,
                    "process_name": "PO-9941.pdf.exe",
                    "parent_process": "winword.exe",
                    "pid": 7710,
                    "command_line": "PO-9941.pdf.exe /c powershell",
                    "sha256": "d" * 64,
                }
            ],
        },
    },
    "S07": {
        "name": "Failed SSH/RDP brute-force burst",
        "expected_malicious": True,
        "expected_relationships": [],
        "log": {
            "hostname": "SRV-AUTH-01",
            "username": "administrator",
            "events": [
                {"event_id": 4625, "username": "administrator", "source_ip": "203.0.113.55"}
                for _ in range(6)
            ],
        },
    },
    "S08": {
        "name": "Benign software installer download",
        "expected_malicious": False,
        "expected_relationships": [],
        "file": {
            "filename": "python-3.11-setup.msi",
            "sha256": "e" * 64,
            "file_size": 25000000,
            "entropy": 5.8,
            "is_executable": False,
            "magic_mismatch": False,
        },
    },
    "S09": {
        "name": "Unrelated same-user events (negative causal test)",
        "expected_malicious": False,
        "expected_relationships": [],
        "email": {
            "sender": "hr@acme.local",
            "recipient": "alex@acme.local",
            "subject": "Holiday Schedule",
            "body": "Check https://portal.acme.local",
            "spf": "pass",
            "dkim": "pass",
            "dmarc": "pass",
        },
        "log": {
            "hostname": "WS-ALEX-01",
            "username": "alex",
            "events": [{"event_id": 4624, "username": "alex", "process_name": "explorer.exe", "pid": 1100}],
        },
    },
    "S10": {
        "name": "Conflicting hash between email attachment and scanned file",
        "expected_malicious": True,
        "expected_relationships": [],
        "email": {
            "sender": "support@partner-portal.xyz",
            "recipient": "ops@acme.local",
            "subject": "Updated Patch",
            "body": "Attached patch.zip",
            "attachment_names": ["patch.zip"],
            "attachment_hashes": ["1" * 64],
            "spf": "fail",
            "dkim": "fail",
            "dmarc": "fail",
        },
        "file": {
            "filename": "patch.zip",
            "sha256": "2" * 64,
            "file_size": 34000,
            "entropy": 7.1,
            "is_executable": False,
            "magic_mismatch": False,
        },
    },
}


def list_scenarios() -> list[dict[str, Any]]:
    return [
        {
            "scenario_id": sid,
            "name": spec["name"],
            "expected_malicious": spec["expected_malicious"],
            "domains": [k for k in ("email", "file", "network", "log") if k in spec],
        }
        for sid, spec in SCENARIOS.items()
    ]


def _persist_finding(
    db: Session,
    organisation_id: str,
    investigation_id: str,
    agent_name: str,
    event_type: str,
    finding: dict[str, Any],
    device_id: str | None,
    user_id: str | None,
    file_hash: str | None,
    observed_at: datetime,
    raw_payload: dict[str, Any],
) -> None:
    ev_id = f"SIM-{uuid.uuid4().hex[:8].upper()}"
    entities = dict(finding.get("entities") or finding.get("indicators") or {})
    if device_id:
        entities.setdefault("device", device_id)
    if user_id:
        entities.setdefault("user", user_id)
    if file_hash:
        hashes = list(entities.get("hashes", []) or [])
        if file_hash not in hashes:
            hashes.append(file_hash)
        entities["hashes"] = hashes
    for k in ("domains", "ips", "domain", "destination_ip", "process_name", "pid", "filename"):
        if k in raw_payload and k not in entities:
            entities[k] = raw_payload[k]
    if raw_payload.get("filename") and "file" not in entities:
        entities["file"] = raw_payload["filename"]
    if raw_payload.get("process_name") and "process" not in entities:
        entities["process"] = raw_payload["process_name"]
    if raw_payload.get("destination_ip") and "ip" not in entities:
        entities["ip"] = raw_payload["destination_ip"]
    if raw_payload.get("attachment_names") and not entities.get("attachments"):
        entities["attachments"] = raw_payload["attachment_names"]
    if isinstance(raw_payload.get("events"), list) and raw_payload["events"]:
        ev0 = raw_payload["events"][0]
        if isinstance(ev0, dict):
            if ev0.get("process_name") and "process" not in entities:
                entities["process"] = ev0["process_name"]
            if ev0.get("pid") and "pid" not in entities:
                entities["pid"] = ev0["pid"]
            if ev0.get("sha256") and "file_hash" not in entities:
                entities["file_hash"] = ev0["sha256"]

    db.add(
        EvidenceRecord(
            evidence_id=ev_id,
            finding_id=f"FND-{ev_id}",
            organisation_id=organisation_id,
            investigation_id=investigation_id,
            source_id=f"SIM-{agent_name}",
            agent_name=agent_name,
            finding_type=event_type,
            data_origin="SCENARIO_REPLAY",
            title=str(finding.get("title") or f"{agent_name} replay finding"),
            summary=str(finding.get("summary") or f"{agent_name} replay finding"),
            severity=str(finding.get("severity") or "informational"),
            confidence=str(finding.get("confidence") or "medium"),
            entities_json=json.dumps(entities),
            raw_excerpt=json.dumps(raw_payload)[:500],
            hash_ref=file_hash,
            event_time=observed_at,
            observed_at=observed_at,
        )
    )


def replay_scenario(
    db: Session,
    scenario_id: str,
    organisation_id: str,
    fault_type: str = "none",
) -> dict[str, Any]:
    if scenario_id not in SCENARIOS:
        raise ValueError(f"Unknown scenario '{scenario_id}'.")
    if fault_type not in FAULT_TYPES:
        raise ValueError(f"Unsupported fault_type '{fault_type}'.")

    spec = SCENARIOS[scenario_id]
    now = datetime.now(timezone.utc)
    inv_id = f"INV-SIM-{scenario_id}-{uuid.uuid4().hex[:6].upper()}"

    initial_type = next((k for k in ("email", "file", "network", "log") if k in spec), "email")
    db.add(
        InvestigationRecord(
            investigation_id=inv_id,
            organisation_id=organisation_id,
            title=f"[Replay {scenario_id}] {spec['name']} (fault={fault_type})",
            initial_event_type=initial_type,
            status="INVESTIGATING",
            created_at=now,
            updated_at=now,
        )
    )
    db.flush()

    simulated_collector_states: dict[str, dict[str, Any]] | None = None
    if fault_type == "collector_outage":
        simulated_collector_states = {
            "windows_event_log": {
                "is_running": False,
                "health": "offline",
                "reason_code": "COLLECTOR_OFFLINE",
            }
        }

    ctx = AgentContext(
        investigation_id=inv_id,
        organisation_id=organisation_id,
        task_id=f"TASK-{inv_id}",
    )

    def _run_agent(agent_name: str, payload: dict[str, Any]) -> dict[str, Any]:
        agent = DEFAULT_AGENT_REGISTRY.get(agent_name)
        if not agent:
            return {"summary": f"{agent_name} unavailable", "severity": "Info", "confidence": 0.5, "risk_score": 0.0, "indicators": {}}
        out = agent.execute(payload, ctx)
        if out.finding is None:
            return {"summary": out.summary, "severity": "Info", "confidence": out.confidence, "risk_score": 0.2, "indicators": {}}
        return out.finding.model_dump() if hasattr(out.finding, "model_dump") else dict(out.finding)

    # Execute relevant analyzers under fault injection without mutating production CollectorHealthRecord
    if "email" in spec:
        ep = dict(spec["email"])
        if fault_type == "missing_identifiers":
            ep.pop("attachment_hashes", None)
            ep.pop("recipient", None)
        res = _run_agent("email_security", ep)
        _persist_finding(
            db,
            organisation_id,
            inv_id,
            "email_security",
            "email",
            res,
            None,
            ep.get("recipient", "").split("@")[0] or None,
            (ep.get("attachment_hashes") or [None])[0],
            now,
            ep,
        )

    if "file" in spec and fault_type != "missing_events":
        fp = dict(spec["file"])
        if fault_type == "missing_identifiers":
            fp.pop("sha256", None)
        if fault_type == "contradictory_observations":
            fp["sha256"] = "9" * 64
        if "content_bytes" not in fp:
            fp["content_bytes"] = b"MZ" + b"\x00" * 128 if fp.get("is_executable") else b"%PDF-1.4\n"
        res = _run_agent("file_security", fp)
        device = spec.get("log", {}).get("hostname")
        user = spec.get("log", {}).get("username")
        _persist_finding(
            db,
            organisation_id,
            inv_id,
            "file_security",
            "file",
            res,
            device,
            user,
            fp.get("sha256"),
            now + timedelta(seconds=1),
            {k: v for k, v in fp.items() if k != "content_bytes"},
        )
        if fault_type == "duplicate_events":
            _persist_finding(
                db,
                organisation_id,
                inv_id,
                "file_security",
                "file",
                res,
                device,
                user,
                fp.get("sha256"),
                now + timedelta(seconds=1),
                {k: v for k, v in fp.items() if k != "content_bytes"},
            )

    if "network" in spec and fault_type != "missing_events":
        np_data = dict(spec["network"])
        obs_time = now + timedelta(hours=3) if fault_type == "timestamp_skew" else now + timedelta(seconds=2)
        res = _run_agent("network_security", np_data)
        device = spec.get("log", {}).get("hostname")
        user = spec.get("log", {}).get("username")
        _persist_finding(
            db,
            organisation_id,
            inv_id,
            "network_security",
            "network",
            res,
            device,
            user,
            None,
            obs_time,
            np_data,
        )

    if "log" in spec and fault_type not in {"collector_outage", "missing_events"}:
        lp = dict(spec["log"])
        if fault_type == "missing_identifiers":
            lp.pop("hostname", None)
        obs_time = now + timedelta(minutes=25) if fault_type == "delayed_events" else now + timedelta(seconds=3)
        res = _run_agent("log_analysis", lp)
        _persist_finding(
            db,
            organisation_id,
            inv_id,
            "log_analysis",
            "log",
            res,
            lp.get("hostname"),
            lp.get("username"),
            None,
            obs_time,
            lp,
        )

    db.commit()

    rels = validate_investigation_relationships(db, inv_id, organisation_id)
    conf = evaluate_evidence_reliability_and_conflicts(db, inv_id, organisation_id)
    gaps = detect_evidence_gaps(
        db,
        inv_id,
        organisation_id,
        simulated_collector_states=simulated_collector_states,
    )
    hyps = generate_and_rank_hypotheses(db, inv_id, organisation_id)

    # Map evidence_id -> agent_name for ground-truth relationship matching
    ev_rows = (
        db.query(EvidenceRecord)
        .filter(
            EvidenceRecord.investigation_id == inv_id,
            EvidenceRecord.organisation_id == organisation_id,
        )
        .all()
    )
    ev_agent = {e.evidence_id: e.agent_name for e in ev_rows}

    expected_rels: set[tuple[str, str, str]] = set(spec.get("expected_relationships", []))
    validated_rels = [r for r in rels if r["validation_status"] == "VALIDATED"]

    matched_expected: set[tuple[str, str, str]] = set()
    rel_tp = 0
    rel_fp = 0
    for r in validated_rels:
        src_a = ev_agent.get(r["source_evidence_id"], "")
        tgt_a = ev_agent.get(r["target_evidence_id"], "")
        rtype = r["relationship_type"]
        fwd = (src_a, tgt_a, rtype)
        rev = (tgt_a, src_a, rtype)
        if fwd in expected_rels:
            rel_tp += 1
            matched_expected.add(fwd)
        elif rev in expected_rels:
            rel_tp += 1
            matched_expected.add(rev)
        else:
            rel_fp += 1

    rel_fn = len(expected_rels - matched_expected)
    rel_precision = round(rel_tp / (rel_tp + rel_fp), 3) if (rel_tp + rel_fp) > 0 else None
    rel_recall = round(rel_tp / (rel_tp + rel_fn), 3) if (rel_tp + rel_fn) > 0 else None
    rel_f1 = (
        round(2 * rel_precision * rel_recall / (rel_precision + rel_recall), 3)
        if (rel_precision is not None and rel_recall is not None and (rel_precision + rel_recall) > 0)
        else None
    )
    false_assoc_rate = round(rel_fp / len(rels), 3) if len(rels) > 0 else None

    detected_malicious = any(
        h["status"] == "leading" and ("H1:" in h["title"] or "H2:" in h["title"])
        for h in hyps
    )
    incident_accuracy = 1.0 if detected_malicious == spec["expected_malicious"] else 0.0

    eval_id = f"EVAL-{uuid.uuid4().hex[:8].upper()}"
    metrics = {
        "evidence_count": len(ev_rows),
        "relationship_count": len(rels),
        "validated_relationships": len(validated_rels),
        "rel_tp": rel_tp,
        "rel_fp": rel_fp,
        "rel_fn": rel_fn,
        "relationship_precision": rel_precision,
        "relationship_recall": rel_recall,
        "relationship_f1": rel_f1,
        "false_association_rate": false_assoc_rate,
        "conflicts_detected": len(conf.get("conflicts", [])),
        "open_gaps": sum(1 for g in gaps if g["resolution_status"] == "open"),
        "not_applicable_gaps": sum(1 for g in gaps if g["resolution_status"] == "not_applicable"),
        "agent_participation": conf.get("agent_participation"),
        "source_availability": conf.get("source_availability"),
        "incident_accuracy": incident_accuracy,
        "leading_hypothesis": hyps[0]["title"] if hyps else None,
        "isolated_collector_fault": simulated_collector_states is not None,
    }

    db.add(
        InvestigationEvaluationRecord(
            eval_id=eval_id,
            organisation_id=organisation_id,
            scenario_id=scenario_id,
            variant_name=fault_type,
            fault_profile_json=json.dumps({"fault_type": fault_type}),
            investigation_id=inv_id,
            metrics_json=json.dumps(metrics),
            created_at=datetime.now(timezone.utc),
        )
    )
    db.commit()

    return {
        "evaluation_id": eval_id,
        "scenario_id": scenario_id,
        "scenario_name": spec["name"],
        "fault_type": fault_type,
        "investigation_id": inv_id,
        "metrics": metrics,
    }
