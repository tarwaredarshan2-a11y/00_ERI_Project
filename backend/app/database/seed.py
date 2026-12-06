"""Initial database seeder for ERI (runs idempotently when database is empty)."""
from __future__ import annotations

import json
import os
import platform
import socket
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import hash_password
from app.models.db_models import (
    AgentStatusRecord,
    EndpointDeviceRecord,
    EvidenceRecord,
    IncidentRecord,
    IntegrationRecord,
    Organisation,
    User,
)


def _register_real_local_host(db: Session, now: datetime) -> None:
    hostname = socket.gethostname()
    dev_id = f"DEV-{hostname.upper()[:16]}"
    if db.query(EndpointDeviceRecord).filter(EndpointDeviceRecord.id == dev_id).first():
        return
    try:
        ip_addr = socket.gethostbyname(hostname)
    except Exception:
        ip_addr = "127.0.0.1"
    db.add(
        EndpointDeviceRecord(
            id=dev_id,
            hostname=hostname,
            os=f"{platform.system()} {platform.release()}",
            ip_address=ip_addr,
            user_email=f"{os.environ.get('USERNAME', 'local')}@{hostname.lower()}",
            status="online",
            last_seen=now,
            organisation_id="ORG-001",
        )
    )


def seed_database(db: Session, include_replay_data: bool | None = None) -> None:
    """Populate minimal auth/org/agent bootstrap; only seed demo/replay records when explicitly enabled."""
    use_replay = settings.seed_demo_data if include_replay_data is None else include_replay_data
    now = datetime.now(timezone.utc)

    if not db.query(Organisation).first():
        db.add(
            Organisation(
                id="ORG-001",
                name="Acme SME Holdings",
                domain="acme-sme.local",
                settings_json=json.dumps(
                    {
                        "retention_days": 90,
                        "require_human_approval": True,
                        "max_upload_size_mb": 25,
                        "llm_enabled": False,
                        "notify_critical_email": True,
                        "operating_mode": settings.operating_mode,
                    }
                ),
            )
        )
        db.add_all(
            [
                User(
                    email="admin@eri-sec.local",
                    full_name="Darshan Tarware",
                    password_hash=hash_password("ERI-Admin-2026!"),
                    role="admin",
                    organisation_id="ORG-001",
                ),
                User(
                    email="analyst@eri-sec.local",
                    full_name="SOC Analyst",
                    password_hash=hash_password("ERI-Analyst-2026!"),
                    role="analyst",
                    organisation_id="ORG-001",
                ),
            ]
        )
        db.add_all(
            [
                AgentStatusRecord(
                    agent_name="email_security",
                    display_name="Email Security Agent",
                    status="active",
                    last_heartbeat=now,
                    tasks_completed=0,
                    failed_tasks=0,
                    avg_processing_ms=0,
                    cpu_pct=0.0,
                    mem_mb=0.0,
                    recent_errors_json="[]",
                ),
                AgentStatusRecord(
                    agent_name="file_security",
                    display_name="File Security Agent",
                    status="active",
                    last_heartbeat=now,
                    tasks_completed=0,
                    failed_tasks=0,
                    avg_processing_ms=0,
                    cpu_pct=0.0,
                    mem_mb=0.0,
                    recent_errors_json="[]",
                ),
                AgentStatusRecord(
                    agent_name="network_security",
                    display_name="Network Security Agent",
                    status="active",
                    last_heartbeat=now,
                    tasks_completed=0,
                    failed_tasks=0,
                    avg_processing_ms=0,
                    cpu_pct=0.0,
                    mem_mb=0.0,
                    recent_errors_json="[]",
                ),
                AgentStatusRecord(
                    agent_name="log_analysis",
                    display_name="Log Analysis Agent",
                    status="active",
                    last_heartbeat=now,
                    tasks_completed=0,
                    failed_tasks=0,
                    avg_processing_ms=0,
                    cpu_pct=0.0,
                    mem_mb=0.0,
                    recent_errors_json="[]",
                ),
            ]
        )
        _register_real_local_host(db, now)
        db.commit()

    if use_replay:
        seed_replay_scenario_data(db)


def seed_replay_scenario_data(db: Session) -> dict[str, int]:
    """Explicitly load recorded scenario replay dataset (never loaded in default live mode)."""
    if db.query(IncidentRecord).filter(IncidentRecord.incident_id == "INC-2026-001").first():
        return {"incidents_added": 0, "devices_added": 0}
    now = datetime.now(timezone.utc)
    devices = []
    for i in range(1, 31):
        devices.append(
            EndpointDeviceRecord(
                id=f"DEV-{i:03d}",
                hostname=f"WS-ACME-{i:02d}",
                os="Windows 11 Pro" if i % 5 != 0 else "Ubuntu 24.04 LTS",
                ip_address=f"10.20.4.{10 + i}",
                user_email=f"employee-{i:02d}@acme-sme.local",
                status="offline" if i in (14, 27) else "online",
                last_seen=now - timedelta(hours=6 if i in (14, 27) else 0, minutes=i),
            )
        )
    db.add_all(devices)

    # Integrations (honest status: local parsers/collectors active, external cloud APIs disconnected until configured)
    db.add_all(
        [
            IntegrationRecord(
                id="INT-M365",
                name="Microsoft 365",
                category="Email",
                status="disconnected",
                last_sync=None,
                permissions_json=json.dumps(["Mail.Read", "SecurityEvents.Read.All"]),
            ),
            IntegrationRecord(
                id="INT-GMAIL",
                name="Gmail Workspace",
                category="Email",
                status="disconnected",
                last_sync=None,
                permissions_json=json.dumps(["gmail.readonly"]),
            ),
            IntegrationRecord(
                id="INT-ZEEK",
                name="Zeek Network Sensor",
                category="Network",
                status="connected",
                last_sync=now - timedelta(minutes=4),
                permissions_json=json.dumps(["conn.log", "dns.log", "http.log"]),
            ),
            IntegrationRecord(
                id="INT-SYSMON",
                name="Microsoft Sysmon",
                category="Endpoint",
                status="connected",
                last_sync=now - timedelta(minutes=2),
                permissions_json=json.dumps(["EventID 1, 3, 11, 22"]),
            ),
            IntegrationRecord(
                id="INT-AUDITD",
                name="Linux auditd",
                category="Endpoint",
                status="connected",
                last_sync=now - timedelta(minutes=6),
                permissions_json=json.dumps(["EXECVE", "USER_AUTH"]),
            ),
            IntegrationRecord(
                id="INT-WAZUH",
                name="Wazuh Agent",
                category="SIEM / EDR",
                status="disconnected",
                last_sync=None,
                permissions_json=json.dumps(["alerts.read"]),
            ),
            IntegrationRecord(
                id="INT-TI",
                name="Threat Intelligence APIs",
                category="Intelligence",
                status="disconnected",
                last_sync=None,
                permissions_json=json.dumps(["hash_lookup", "domain_reputation"]),
            ),
        ]
    )

    # Primary flagship incident INC-2026-001
    t0 = now - timedelta(hours=3)
    db.add_all(
        [
            IncidentRecord(
                incident_id="INC-2026-001",
                organisation_id="ORG-001",
                title="Possible phishing-led account compromise",
                category="phishing_account_compromise",
                severity="high",
                confidence=87.0,
                confidence_method="deterministic_entity_and_agent_coverage",
                status="under_investigation",
                affected_entity="employee-07@acme-sme.local",
                assigned_analyst="Darshan Tarware",
                related_agents_json=json.dumps(
                    ["email_security", "file_security", "network_security", "log_analysis"]
                ),
                summary_what="Employee-07 received an invoice-themed email containing a PDF with an embedded external URL, followed by an outbound connection to the extracted domain and an unusual authentication sequence.",
                summary_why="DKIM and DMARC failed on the inbound message, the PDF contained an active external link, and endpoint logs recorded multiple failed logins prior to a successful session.",
                summary_assets="employee-07@acme-sme.local, WS-ACME-07 (10.20.4.17), invoice_q4_2026.pdf",
                summary_confirmed="Email received from external domain; PDF SHA-256 computed and URL extracted; DNS/TCP connection to login-verify-acme.xyz observed; 4 failed auth attempts followed by success.",
                summary_uncertain="Causal link between the PDF URL click and the subsequent authentication event requires browser/proxy confirmation; dynamic sandbox execution was not performed.",
                recommended_actions_json=json.dumps(
                    [
                        {
                            "id": "ACT-001",
                            "title": "Verify the affected user's account sign-in activity",
                            "priority": "High",
                            "reason": "Confirm whether the post-failure login at 09:08 was legitimate or attacker-initiated.",
                            "expected_outcome": "Determine active session validity and source geolocation.",
                            "approval_required": False,
                            "execution_status": "in_progress",
                        },
                        {
                            "id": "ACT-002",
                            "title": "Investigate suspicious domain login-verify-acme.xyz",
                            "priority": "High",
                            "reason": "Domain was extracted from PDF attachment and contacted by WS-ACME-07 within 2 minutes.",
                            "expected_outcome": "Assess domain registration age and block at DNS/firewall if malicious.",
                            "approval_required": True,
                            "execution_status": "pending_approval",
                        },
                        {
                            "id": "ACT-003",
                            "title": "Revoke active OAuth/SSO sessions for employee-07",
                            "priority": "High",
                            "reason": "Prevent persistent access if credentials were harvested.",
                            "expected_outcome": "Force re-authentication with MFA verification.",
                            "approval_required": True,
                            "execution_status": "pending_approval",
                        },
                        {
                            "id": "ACT-004",
                            "title": "Isolate WS-ACME-07 if compromise is confirmed",
                            "priority": "Critical",
                            "reason": "Contain lateral movement risk on internal subnet 10.20.4.0/24.",
                            "expected_outcome": "Host quarantined pending forensic triage.",
                            "approval_required": True,
                            "execution_status": "pending_approval",
                        },
                    ]
                ),
                audit_history_json=json.dumps(
                    [
                        {
                            "timestamp": (t0 + timedelta(minutes=10)).isoformat(),
                            "actor": "ERI Coordinator",
                            "action": "incident_created",
                            "details": "Correlated E-101, F-205, N-304, L-402 across 4 specialist agents.",
                        },
                        {
                            "timestamp": (t0 + timedelta(minutes=18)).isoformat(),
                            "actor": "Darshan Tarware",
                            "action": "status_changed",
                            "details": "Moved status from New to Under investigation.",
                        },
                    ]
                ),
                created_at=t0 + timedelta(minutes=10),
                updated_at=t0 + timedelta(minutes=18),
            ),
            IncidentRecord(
                incident_id="INC-2026-002",
                organisation_id="ORG-001",
                title="Encoded PowerShell execution from Office parent process",
                category="endpoint_execution",
                severity="critical",
                confidence=91.5,
                confidence_method="sigma_rule_and_file_hash_match",
                status="awaiting_approval",
                affected_entity="WS-ACME-12",
                assigned_analyst="SOC Analyst",
                related_agents_json=json.dumps(["file_security", "log_analysis"]),
                summary_what="winword.exe spawned powershell.exe with an encoded command payload on WS-ACME-12.",
                summary_why="Parent-child process lineage matches Sigma rule for Office macro payload execution.",
                summary_assets="WS-ACME-12 (10.20.4.22), employee-12@acme-sme.local",
                summary_confirmed="Sysmon EventID 1 recorded winword.exe -> powershell.exe -enc; macro-enabled .docm hash recorded.",
                summary_uncertain="Decoded script payload network callback target not yet observed in Zeek logs.",
                recommended_actions_json=json.dumps(
                    [
                        {
                            "id": "ACT-201",
                            "title": "Isolate WS-ACME-12 from corporate network",
                            "priority": "Critical",
                            "reason": "High-confidence Office macro execution chain.",
                            "expected_outcome": "Endpoint isolated pending memory and disk triage.",
                            "approval_required": True,
                            "execution_status": "pending_approval",
                        }
                    ]
                ),
                audit_history_json=json.dumps(
                    [
                        {
                            "timestamp": (now - timedelta(hours=5)).isoformat(),
                            "actor": "ERI Coordinator",
                            "action": "incident_created",
                            "details": "Correlated File and Log findings on WS-ACME-12.",
                        }
                    ]
                ),
                created_at=now - timedelta(hours=5),
                updated_at=now - timedelta(hours=4),
            ),
            IncidentRecord(
                incident_id="INC-2026-003",
                organisation_id="ORG-001",
                title="High-entropy DNS tunnelling pattern from engineering workstation",
                category="dns_anomaly",
                severity="medium",
                confidence=72.0,
                confidence_method="dns_entropy_and_query_length",
                status="new",
                affected_entity="WS-ACME-19",
                assigned_analyst=None,
                related_agents_json=json.dumps(["network_security"]),
                summary_what="Repeated long subdomain queries (>64 chars) with elevated Shannon entropy to cdn-telemetry.top.",
                summary_why="Query length and entropy exceed baseline corporate DNS profile.",
                summary_assets="WS-ACME-19 (10.20.4.29), cdn-telemetry.top",
                summary_confirmed="42 anomalous DNS TXT/A queries recorded over 15 minutes.",
                summary_uncertain="Could be benign telemetry SDK; endpoint process attribution pending Log Agent correlation.",
                recommended_actions_json=json.dumps(
                    [
                        {
                            "id": "ACT-301",
                            "title": "Inspect running processes on WS-ACME-19",
                            "priority": "Medium",
                            "reason": "Identify which process generated the DNS queries.",
                            "expected_outcome": "Determine if benign updater or covert channel.",
                            "approval_required": False,
                            "execution_status": "pending_approval",
                        }
                    ]
                ),
                audit_history_json=json.dumps([]),
                created_at=now - timedelta(hours=8),
                updated_at=now - timedelta(hours=8),
            ),
            IncidentRecord(
                incident_id="INC-2026-004",
                organisation_id="ORG-001",
                title="Executive impersonation BEC wire-transfer request",
                category="bec_impersonation",
                severity="high",
                confidence=84.0,
                confidence_method="header_auth_and_bec_rules",
                status="resolved",
                affected_entity="finance@acme-sme.local",
                assigned_analyst="Darshan Tarware",
                related_agents_json=json.dumps(["email_security"]),
                summary_what="External sender spoofed CEO display name requesting urgent IBAN update for vendor settlement.",
                summary_why="Reply-To domain differed from From domain and SPF/DMARC failed.",
                summary_assets="finance@acme-sme.local",
                summary_confirmed="Email quarantined prior to payment action.",
                summary_uncertain="None; confirmed social engineering attempt.",
                recommended_actions_json=json.dumps([]),
                audit_history_json=json.dumps([]),
                created_at=now - timedelta(days=1, hours=4),
                updated_at=now - timedelta(days=1),
            ),
        ]
    )

    # Seed Evidence records for INC-2026-001..004
    db.add_all(
        [
            EvidenceRecord(
                evidence_id="EVID-101",
                finding_id="E-101",
                agent_name="email_security",
                organisation_id="ORG-001",
                source_id="SRC-M365-007",
                finding_type="email_authentication_and_bec",
                severity="high",
                confidence="high",
                confidence_method="header_auth_and_bec_rules",
                event_time=t0,
                observed_at=t0 + timedelta(seconds=6),
                title="Suspicious invoice email received by employee-07",
                summary="DKIM=Fail, DMARC=Fail, Reply-To mismatch (billing-portal.xyz), BEC urgent_payment indicator.",
                raw_excerpt="From: accounts@vendor-billing.com\nTo: employee-07@acme-sme.local\nSubject: URGENT: Overdue Invoice #INV-8841\nAuthentication-Results: spf=pass dkim=fail dmarc=fail",
                entities_json=json.dumps(
                    {
                        "user": "employee-07@acme-sme.local",
                        "sender": "accounts@vendor-billing.com",
                        "domain": "login-verify-acme.xyz",
                        "attachments": ["invoice_q4_2026.pdf"],
                    }
                ),
                limitations_json=json.dumps(["ARC header not present on inbound relay"]),
                method="python_email_parser_spf_dkim_dmarc_bec",
                incident_id="INC-2026-001",
            ),
            EvidenceRecord(
                evidence_id="EVID-205",
                finding_id="F-205",
                agent_name="file_security",
                organisation_id="ORG-001",
                source_id="SRC-EMAIL-007",
                finding_type="embedded_url",
                severity="medium",
                confidence="high",
                confidence_method="static_magic_yara_url_extraction",
                event_time=t0 + timedelta(minutes=3),
                observed_at=t0 + timedelta(minutes=3, seconds=8),
                title="Suspicious PDF attachment inspected (invoice_q4_2026.pdf)",
                summary="Extracted embedded URL https://login-verify-acme.xyz/auth from PDF annotation object.",
                raw_excerpt="Filename: invoice_q4_2026.pdf\nSHA-256: a3f8c21d9b7e4012a9c8e55b12d0f4e8c91a7b3d2e4f5a6b7c8d9e0f1a2b3c4d\nMIME: application/pdf",
                entities_json=json.dumps(
                    {
                        "file": "invoice_q4_2026.pdf",
                        "file_hash": "a3f8c21d9b7e4012a9c8e55b12d0f4e8c91a7b3d2e4f5a6b7c8d9e0f1a2b3c4d",
                        "domain": "login-verify-acme.xyz",
                        "urls": ["https://login-verify-acme.xyz/auth"],
                    }
                ),
                limitations_json=json.dumps(["Dynamic sandbox execution not performed"]),
                method="sha256_magic_yara_static_parser",
                hash_ref="a3f8c21d9b7e4012a9c8e55b12d0f4e8c91a7b3d2e4f5a6b7c8d9e0f1a2b3c4d",
                incident_id="INC-2026-001",
            ),
            EvidenceRecord(
                evidence_id="EVID-304",
                finding_id="N-304",
                agent_name="network_security",
                organisation_id="ORG-001",
                source_id="SRC-ZEEK-01",
                finding_type="network_anomaly",
                severity="high",
                confidence="high",
                confidence_method="dns_entropy_and_port_heuristics",
                event_time=t0 + timedelta(minutes=5),
                observed_at=t0 + timedelta(minutes=5, seconds=4),
                title="External connection to extracted domain login-verify-acme.xyz",
                summary="WS-ACME-07 resolved login-verify-acme.xyz (185.220.101.44) and initiated HTTPS connection.",
                raw_excerpt="src_ip=10.20.4.17 dst_ip=185.220.101.44 dst_port=443 proto=tcp domain=login-verify-acme.xyz bytes_out=48210",
                entities_json=json.dumps(
                    {
                        "device": "WS-ACME-07",
                        "ip": "185.220.101.44",
                        "source_ip": "10.20.4.17",
                        "domain": "login-verify-acme.xyz",
                    }
                ),
                limitations_json=json.dumps(["TLS payload encrypted; HTTP URI path not visible"]),
                method="zeek_flow_dns_anomaly_engine",
                incident_id="INC-2026-001",
            ),
            EvidenceRecord(
                evidence_id="EVID-402",
                finding_id="L-402",
                agent_name="log_analysis",
                organisation_id="ORG-001",
                source_id="SRC-SYSMON-07",
                finding_type="suspicious_endpoint_sequence",
                severity="high",
                confidence="high",
                confidence_method="sigma_and_temporal_sequence_rules",
                event_time=t0 + timedelta(minutes=8),
                observed_at=t0 + timedelta(minutes=8, seconds=5),
                title="Unusual authentication event sequence on WS-ACME-07",
                summary="4 failed authentication events followed by successful token issuance for employee-07@acme-sme.local.",
                raw_excerpt="EventID=4625/4624 User=employee-07@acme-sme.local Host=WS-ACME-07 SourceIP=185.220.101.44",
                entities_json=json.dumps(
                    {
                        "user": "employee-07@acme-sme.local",
                        "device": "WS-ACME-07",
                        "ip": "185.220.101.44",
                    }
                ),
                limitations_json=json.dumps(["Identity provider conditional-access log not yet ingested"]),
                method="sigma_and_sequence_engine",
                incident_id="INC-2026-001",
            ),
            EvidenceRecord(
                evidence_id="EVID-501",
                finding_id="L-501",
                agent_name="log_analysis",
                organisation_id="ORG-001",
                source_id="SRC-SYSMON-12",
                finding_type="suspicious_endpoint_sequence",
                severity="critical",
                confidence="high",
                confidence_method="sigma_and_temporal_sequence_rules",
                event_time=now - timedelta(hours=5),
                observed_at=now - timedelta(hours=5),
                title="winword.exe spawned encoded PowerShell on WS-ACME-12",
                summary="Office parent process winword.exe launched powershell.exe -EncodedCommand.",
                raw_excerpt="Parent=winword.exe Process=powershell.exe Cmd=powershell.exe -enc SQBFAFgA...",
                entities_json=json.dumps({"device": "WS-ACME-12", "user": "employee-12@acme-sme.local"}),
                limitations_json=json.dumps(["ScriptBlock logging disabled on host"]),
                method="sigma_and_sequence_engine",
                incident_id="INC-2026-002",
            ),
            EvidenceRecord(
                evidence_id="EVID-601",
                finding_id="N-601",
                agent_name="network_security",
                organisation_id="ORG-001",
                source_id="SRC-ZEEK-01",
                finding_type="network_anomaly",
                severity="medium",
                confidence="medium",
                confidence_method="dns_entropy_and_port_heuristics",
                event_time=now - timedelta(hours=8),
                observed_at=now - timedelta(hours=8),
                title="High-entropy DNS queries to cdn-telemetry.top",
                summary="42 DNS queries with label length >64 chars from WS-ACME-19.",
                raw_excerpt="src_ip=10.20.4.29 query=a9f8c2d1e4b7a6c5d9e0f1a2b3c4d5e6f7a8b9c0.cdn-telemetry.top",
                entities_json=json.dumps({"device": "WS-ACME-19", "domain": "cdn-telemetry.top"}),
                limitations_json=json.dumps(["Process-to-socket mapping requires Sysmon EventID 22"]),
                method="zeek_flow_dns_anomaly_engine",
                incident_id="INC-2026-003",
            ),
        ]
    )

    db.commit()
    return {"incidents_added": 3, "devices_added": len(devices)}
    return {"incidents_added": 3, "devices_added": len(devices)}
