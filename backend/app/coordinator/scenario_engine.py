from __future__ import annotations

import json
import time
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
        "expected_pair_relationships": [
            ("email_0", "file_0", "HASH_MATCH"),
            ("file_0", "email_0", "ATTACHED_TO"),
            ("email_0", "network_0", "CONNECTED_TO"),
            ("file_0", "network_0", "OBSERVED_ON"),
            ("file_0", "log_0", "HASH_MATCH"),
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
        "expected_pair_relationships": [
            ("email_0", "file_0", "HASH_MATCH"),
            ("file_0", "email_0", "ATTACHED_TO"),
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
        "expected_pair_relationships": [
            ("file_0", "log_0", "OBSERVED_ON"),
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
        "expected_pair_relationships": [
            ("network_0", "log_0", "OBSERVED_ON"),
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
        "expected_pair_relationships": [
            ("email_0", "network_0", "CONNECTED_TO"),
        ],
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
        "expected_pair_relationships": [
            ("email_0", "file_0", "HASH_MATCH"),
            ("file_0", "email_0", "ATTACHED_TO"),
            ("file_0", "log_0", "OBSERVED_ON"),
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
        "expected_pair_relationships": [],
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
        "expected_pair_relationships": [],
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
        "expected_pair_relationships": [],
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
        "expected_pair_relationships": [],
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
    "S11": {
        "name": "Benign admin maintenance script",
        "expected_malicious": False,
        "expected_pair_relationships": [],
        "log": {
            "hostname": "SRV-MAINT-01",
            "username": "it_admin",
            "events": [
                {"event_id": 4624, "username": "it_admin", "process_name": "services.exe", "pid": 900}
            ],
        },
    },
    "S12": {
        "name": "Domain mentioned in email and file without network flow",
        "expected_malicious": False,
        "expected_pair_relationships": [
            ("email_0", "file_0", "HASH_MATCH"),
            ("file_0", "email_0", "ATTACHED_TO"),
        ],
        "email": {
            "sender": "news@partner.org",
            "recipient": "team@acme.local",
            "subject": "Vendor Security Bulletin",
            "body": "Reference domain notice: vendor-docs.org",
            "attachment_names": ["bulletin.pdf"],
            "attachment_hashes": ["f" * 64],
            "spf": "pass",
            "dkim": "pass",
            "dmarc": "pass",
        },
        "file": {
            "filename": "bulletin.pdf",
            "sha256": "f" * 64,
            "domain": "vendor-docs.org",
            "file_size": 15000,
            "entropy": 4.1,
            "is_executable": False,
            "magic_mismatch": False,
        },
    },
    "S13": {
        "name": "Multi-stage spearphish with malicious macro and C2",
        "expected_malicious": True,
        "expected_pair_relationships": [
            ("email_0", "file_0", "HASH_MATCH"),
            ("file_0", "email_0", "ATTACHED_TO"),
            ("email_0", "network_0", "CONNECTED_TO"),
            ("file_0", "network_0", "OBSERVED_ON"),
        ],
        "email": {
            "sender": "ceo-office@corp-verify.top",
            "recipient": "treasury@acme.local",
            "subject": "Q4 Wire Approval Sheet",
            "body": "Enable macros and sync with https://corp-verify.top/api",
            "urls": ["https://corp-verify.top/api"],
            "attachment_names": ["Q4_Wire.xlsm"],
            "attachment_hashes": ["3" * 64],
            "spf": "fail",
            "dkim": "fail",
            "dmarc": "fail",
        },
        "file": {
            "filename": "Q4_Wire.xlsm",
            "sha256": "3" * 64,
            "file_size": 64000,
            "entropy": 7.2,
            "is_executable": True,
            "magic_mismatch": False,
        },
        "network": {
            "source_ip": "10.0.4.12",
            "destination_ip": "198.51.100.88",
            "domain": "corp-verify.top",
            "port": 443,
            "protocol": "TLS",
            "connection_count": 9,
        },
        "log": {
            "hostname": "PC-TRS-01",
            "username": "treasury",
            "events": [
                {
                    "event_id": 4688,
                    "process_name": "cmd.exe",
                    "parent_process": "excel.exe",
                    "pid": 8812,
                    "command_line": "cmd.exe /c powershell -enc SQBFAFgA",
                }
            ],
        },
    },
    "S14": {
        "name": "Benign CDN software update with HTTPS flow",
        "expected_malicious": False,
        "expected_pair_relationships": [
            ("file_0", "network_0", "OBSERVED_ON"),
        ],
        "file": {
            "filename": "edge-update.msi",
            "sha256": "4" * 64,
            "file_size": 14000000,
            "entropy": 5.4,
            "is_executable": False,
            "magic_mismatch": False,
        },
        "network": {
            "source_ip": "10.0.5.20",
            "destination_ip": "13.107.42.14",
            "domain": "msedge.api.cdp.microsoft.com",
            "port": 443,
            "protocol": "TLS",
            "connection_count": 2,
        },
        "log": {
            "hostname": "WS-DEV-09",
            "username": "dev_user",
            "events": [
                {"event_id": 4624, "username": "dev_user", "process_name": "msiexec.exe", "pid": 2204}
            ],
        },
    },
    "S15": {
        "name": "Spoofed header alert with benign PDF (no execution)",
        "expected_malicious": False,
        "expected_pair_relationships": [
            ("email_0", "file_0", "HASH_MATCH"),
            ("file_0", "email_0", "ATTACHED_TO"),
        ],
        "email": {
            "sender": "noreply@mailer-relay.com",
            "recipient": "sales@acme.local",
            "subject": "Monthly Brochure",
            "body": "See attached brochure.",
            "attachment_names": ["brochure.pdf"],
            "attachment_hashes": ["5" * 64],
            "spf": "softfail",
            "dkim": "pass",
            "dmarc": "pass",
        },
        "file": {
            "filename": "brochure.pdf",
            "sha256": "5" * 64,
            "file_size": 21000,
            "entropy": 4.3,
            "is_executable": False,
            "magic_mismatch": False,
        },
    },
    "S16": {
        "name": "Lateral movement over SMB with suspicious script",
        "expected_malicious": True,
        "expected_pair_relationships": [
            ("network_0", "log_0", "OBSERVED_ON"),
        ],
        "network": {
            "source_ip": "10.0.1.24",
            "destination_ip": "10.0.1.99",
            "port": 445,
            "protocol": "SMB",
            "connection_count": 18,
            "process_name": "psexec.exe",
            "pid": 3910,
        },
        "log": {
            "hostname": "SRV-FILE-02",
            "username": "svc_backup",
            "events": [
                {
                    "event_id": 4688,
                    "process_name": "psexec.exe",
                    "parent_process": "services.exe",
                    "pid": 3910,
                    "command_line": "psexec.exe \\\\10.0.1.99 cmd.exe",
                }
            ],
        },
    },
    "S17": {
        "name": "Outbound port scan reconnaissance",
        "expected_malicious": True,
        "expected_pair_relationships": [],
        "network": {
            "source_ip": "10.0.3.44",
            "destination_ip": "203.0.113.99",
            "port": 22,
            "protocol": "TCP",
            "connection_count": 120,
            "distinct_ports": 48,
        },
    },
    "S18": {
        "name": "Benign user email and routine document save",
        "expected_malicious": False,
        "expected_pair_relationships": [],
        "email": {
            "sender": "ops@acme.local",
            "recipient": "maria@acme.local",
            "subject": "Team Meeting Notes",
            "body": "Notes posted internally.",
            "spf": "pass",
            "dkim": "pass",
            "dmarc": "pass",
        },
        "file": {
            "filename": "notes.txt",
            "sha256": "6" * 64,
            "file_size": 1200,
            "entropy": 3.4,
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
) -> str:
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
    return ev_id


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

    started = time.perf_counter()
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
            return {"summary": f"{agent_name} unavailable", "severity": "informational", "confidence": "low", "indicators": {}}
        out = agent.execute(payload, ctx)
        if out.finding is None:
            return {"summary": out.summary, "severity": "informational", "confidence": "medium", "indicators": {}}
        return out.finding.model_dump() if hasattr(out.finding, "model_dump") else dict(out.finding)

    # Track exact artifact keys per persisted evidence_id for exact-pair ground truth
    ev_to_artifact: dict[str, str] = {}

    if "email" in spec:
        ep = dict(spec["email"])
        if fault_type == "missing_identifiers":
            ep.pop("attachment_hashes", None)
            ep.pop("recipient", None)
        res = _run_agent("email_security", ep)
        ev_id = _persist_finding(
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
        ev_to_artifact[ev_id] = "email_0"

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
        ev_id = _persist_finding(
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
        ev_to_artifact[ev_id] = "file_0"
        if fault_type == "duplicate_events":
            dup_id = _persist_finding(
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
            ev_to_artifact[dup_id] = "file_0_dup"

    if "network" in spec and fault_type != "missing_events":
        np_data = dict(spec["network"])
        obs_time = now + timedelta(hours=3) if fault_type == "timestamp_skew" else now + timedelta(seconds=2)
        res = _run_agent("network_security", np_data)
        device = spec.get("log", {}).get("hostname")
        user = spec.get("log", {}).get("username")
        ev_id = _persist_finding(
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
        ev_to_artifact[ev_id] = "network_0"

    if "log" in spec and fault_type not in {"collector_outage", "missing_events"}:
        lp = dict(spec["log"])
        if fault_type == "missing_identifiers":
            lp.pop("hostname", None)
        obs_time = now + timedelta(minutes=25) if fault_type == "delayed_events" else now + timedelta(seconds=3)
        res = _run_agent("log_analysis", lp)
        ev_id = _persist_finding(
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
        ev_to_artifact[ev_id] = "log_0"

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

    ev_rows = (
        db.query(EvidenceRecord)
        .filter(
            EvidenceRecord.investigation_id == inv_id,
            EvidenceRecord.organisation_id == organisation_id,
        )
        .all()
    )

    # Exact evidence-pair ground-truth matching (prevents duplicate TP counting)
    expected_pairs: set[tuple[str, str, str]] = set(spec.get("expected_pair_relationships", []))
    validated_rels = [r for r in rels if r["validation_status"] == "VALIDATED"]

    matched_expected: set[tuple[str, str, str]] = set()
    rel_tp = 0
    rel_fp = 0
    for r in validated_rels:
        src_art = ev_to_artifact.get(r["source_evidence_id"], r["source_evidence_id"])
        tgt_art = ev_to_artifact.get(r["target_evidence_id"], r["target_evidence_id"])
        rtype = r["relationship_type"]
        fwd = (src_art, tgt_art, rtype)
        rev = (tgt_art, src_art, rtype)
        if fwd in expected_pairs and fwd not in matched_expected:
            rel_tp += 1
            matched_expected.add(fwd)
        elif rev in expected_pairs and rev not in matched_expected:
            rel_tp += 1
            matched_expected.add(rev)
        else:
            rel_fp += 1

    rel_fn = len(expected_pairs - matched_expected)
    rel_precision = round(rel_tp / (rel_tp + rel_fp), 3) if (rel_tp + rel_fp) > 0 else None
    rel_recall = round(rel_tp / (rel_tp + rel_fn), 3) if (rel_tp + rel_fn) > 0 else None
    rel_f1 = (
        round(2 * rel_precision * rel_recall / (rel_precision + rel_recall), 3)
        if (rel_precision is not None and rel_recall is not None and (rel_precision + rel_recall) > 0)
        else None
    )
    false_assoc_rate = round(rel_fp / len(rels), 3) if len(rels) > 0 else None

    detected_malicious = any(
        h["status"] in {"leading", "candidate"} and ("H1:" in h["title"] or "H2:" in h["title"]) and h["rank_score"] >= 0.45
        for h in hyps
    )
    undetermined_outcome = any(
        h["status"] in {"undetermined", "insufficient_evidence"} and h["title"].startswith("H4:")
        for h in hyps
    )
    incident_accuracy = 1.0 if detected_malicious == spec["expected_malicious"] else 0.0
    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)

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
        "detected_malicious": detected_malicious,
        "expected_malicious": spec["expected_malicious"],
        "undetermined_outcome": undetermined_outcome,
        "incident_accuracy": incident_accuracy,
        "leading_hypothesis": hyps[0]["title"] if hyps else None,
        "isolated_collector_fault": simulated_collector_states is not None,
        "latency_ms": latency_ms,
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


def _prf(tp: int, fp: int, fn: int, tn: int) -> dict[str, float | None]:
    prec = round(tp / (tp + fp), 3) if (tp + fp) > 0 else None
    rec = round(tp / (tp + fn), 3) if (tp + fn) > 0 else None
    f1 = round(2 * prec * rec / (prec + rec), 3) if (prec is not None and rec is not None and (prec + rec) > 0) else None
    fpr = round(fp / (fp + tn), 3) if (fp + tn) > 0 else None
    return {"precision": prec, "recall": rec, "f1": f1, "fpr": fpr}


def run_benchmark_suite(db: Session, organisation_id: str) -> dict[str, Any]:
    """Run all scenarios under baseline & outage faults and compare baselines + ablations."""
    baseline_runs: list[dict[str, Any]] = []
    outage_runs: list[dict[str, Any]] = []

    for sid in sorted(SCENARIOS.keys()):
        baseline_runs.append(replay_scenario(db, sid, organisation_id, fault_type="none"))
        outage_runs.append(replay_scenario(db, sid, organisation_id, fault_type="collector_outage"))

    # Compute comparative metrics across configurations on the 18 scenarios
    eri_tp = eri_fp = eri_fn = eri_tn = 0
    ind_tp = ind_fp = ind_fn = ind_tn = 0
    naive_tp = naive_fp = naive_fn = naive_tn = 0
    no_rel_tp = no_rel_fp = no_rel_fn = no_rel_tn = 0

    rel_tp_sum = rel_fp_sum = rel_fn_sum = 0
    naive_rel_tp_sum = naive_rel_fp_sum = 0
    latencies: list[float] = []

    for run in baseline_runs:
        m = run["metrics"]
        inv_id = run["investigation_id"]
        exp = bool(m["expected_malicious"])
        latencies.append(float(m["latency_ms"]))

        rel_tp_sum += int(m["rel_tp"])
        rel_fp_sum += int(m["rel_fp"])
        rel_fn_sum += int(m["rel_fn"])

        # 1. ERI-X Full
        pred_eri = bool(m["detected_malicious"])
        if pred_eri and exp:
            eri_tp += 1
        elif pred_eri and not exp:
            eri_fp += 1
        elif not pred_eri and exp:
            eri_fn += 1
        else:
            eri_tn += 1

        # 2. Individual agents (any single agent severity in medium/high/critical triggers alert)
        ev_rows = db.query(EvidenceRecord).filter(EvidenceRecord.investigation_id == inv_id).all()
        pred_ind = any((e.severity or "").lower() in {"medium", "high", "critical"} for e in ev_rows)
        if pred_ind and exp:
            ind_tp += 1
        elif pred_ind and not exp:
            ind_fp += 1
        elif not pred_ind and exp:
            ind_fn += 1
        else:
            ind_tn += 1

        # 3. Naive unvalidated correlation (all pairs treated as connected if >=2 events)
        n_ev = len(ev_rows)
        total_pairs = n_ev * (n_ev - 1) // 2
        exp_pairs = len(SCENARIOS[run["scenario_id"]].get("expected_pair_relationships", []))
        naive_rel_tp_sum += min(total_pairs, exp_pairs)
        naive_rel_fp_sum += max(0, total_pairs - exp_pairs)
        pred_naive = pred_ind or total_pairs > 0
        if pred_naive and exp:
            naive_tp += 1
        elif pred_naive and not exp:
            naive_fp += 1
        elif not pred_naive and exp:
            naive_fn += 1
        else:
            naive_tn += 1

        # 4. Ablation: without relationship validation (severity-only aggregation without causal links)
        elevated_agents = len({e.agent_name for e in ev_rows if (e.severity or "").lower() in {"medium", "high", "critical"}})
        pred_no_rel = elevated_agents >= 1
        if pred_no_rel and exp:
            no_rel_tp += 1
        elif pred_no_rel and not exp:
            no_rel_fp += 1
        elif not pred_no_rel and exp:
            no_rel_fn += 1
        else:
            no_rel_tn += 1

    outage_undetermined = sum(1 for r in outage_runs if r["metrics"]["open_gaps"] > 0)
    eri_rel_prf = _prf(rel_tp_sum, rel_fp_sum, rel_fn_sum, 0)
    naive_rel_prec = round(naive_rel_tp_sum / (naive_rel_tp_sum + naive_rel_fp_sum), 3) if (naive_rel_tp_sum + naive_rel_fp_sum) > 0 else None

    return {
        "scenario_count": len(baseline_runs),
        "avg_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
        "missing_telemetry_gap_detection_rate": round(outage_undetermined / len(outage_runs), 3) if outage_runs else 0.0,
        "comparisons": {
            "individual_agents_only": _prf(ind_tp, ind_fp, ind_fn, ind_tn),
            "naive_unvalidated_correlation": {**_prf(naive_tp, naive_fp, naive_fn, naive_tn), "relationship_precision": naive_rel_prec},
            "ablation_no_relationship_validation": _prf(no_rel_tp, no_rel_fp, no_rel_fn, no_rel_tn),
            "eri_x_full": {
                **_prf(eri_tp, eri_fp, eri_fn, eri_tn),
                "relationship_precision": eri_rel_prf["precision"],
                "relationship_recall": eri_rel_prf["recall"],
                "relationship_f1": eri_rel_prf["f1"],
            },
        },
        "baseline_runs": baseline_runs,
        "outage_runs": outage_runs,
    }
