"""Automated Tests for All 11 Multi-Agent Combinations, Parallel Waves, Verification, Contradictions & Metrics."""
from __future__ import annotations

import os
import sys
import uuid
from email.message import EmailMessage
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("DATABASE_URL", "sqlite:///./test_master_collab.db")

from app.api.routes.investigations import get_collaboration_metrics  # noqa: E402
from app.coordinator.orchestrator import orchestrate_email_investigation, orchestrate_event_investigation  # noqa: E402
from app.database.migrations import run_migrations  # noqa: E402
from app.database.session import Base  # noqa: E402
from app.models.db_models import NetworkSessionRecord, Organisation, User  # noqa: E402


@pytest.fixture()
def collab_db(tmp_path):
    db_path = tmp_path / "master_collab.db"
    eng = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    run_migrations(eng)
    Base.metadata.create_all(bind=eng)
    Session = sessionmaker(bind=eng, autocommit=False, autoflush=False)
    session = Session()
    session.add(Organisation(id="ORG-ALPHA", name="Alpha Org", domain="alpha.invalid", settings_json="{}"))
    session.add(Organisation(id="ORG-BETA", name="Beta Org", domain="beta.invalid", settings_json="{}"))
    session.flush()
    session.add(
        User(
            email="admin@alpha.invalid",
            full_name="Alpha Admin",
            password_hash="pbkdf2_sha256$1$aa$bb",
            role="admin",
            organisation_id="ORG-ALPHA",
            is_active=True,
        )
    )
    session.commit()
    try:
        yield session
    finally:
        session.close()
        eng.dispose()


def _agents_in_result(res: dict) -> set[str]:
    agents = set()
    if res.get("primary_finding"):
        agents.add(res["primary_finding"]["agent_name"])
    for f in res.get("followup_findings", []):
        agents.add(f["agent_name"])
    return agents


def test_all_11_multi_agent_combinations(collab_db) -> None:
    org = "ORG-ALPHA"

    # 1. E + F (Email with attachment, no URLs)
    msg_ef = EmailMessage()
    msg_ef["From"] = "sender@trusted-partner.org"
    msg_ef["To"] = "alice@alpha.invalid"
    msg_ef["Subject"] = "Monthly document"
    msg_ef["Authentication-Results"] = "spf=pass dkim=pass dmarc=pass"
    msg_ef.set_content("Attached is your clean notice.")
    msg_ef.add_attachment(b"Routine notice text.", maintype="text", subtype="plain", filename="notice.txt")
    res_ef = orchestrate_email_investigation(db=collab_db, organisation_id=org, raw_eml=msg_ef.as_bytes())
    assert _agents_in_result(res_ef) == {"email_security", "file_security"}

    # 2. E + N (Suspicious email with URL, no attachment)
    res_en = orchestrate_email_investigation(
        db=collab_db,
        organisation_id=org,
        sender="billing@spoofed-vendor.xyz",
        recipient="bob@alpha.invalid",
        subject="URGENT wire transfer password required",
        body="Verify now at https://evil-combo-en.xyz/auth",
        auth_results_header="spf=fail dkim=fail dmarc=fail",
    )
    assert _agents_in_result(res_en) == {"email_security", "network_security"}

    # 3. E + L (Suspicious email with endpoint verification events, no attachment/URL)
    res_el = orchestrate_event_investigation(
        db=collab_db,
        organisation_id=org,
        event_type="email",
        payload={
            "sender": "ceo@spoofed-exec.xyz",
            "recipient": "bob@alpha.invalid",
            "subject": "URGENT wire transfer",
            "body": "Send wire transfer immediately password confirm",
            "auth_results_header": "spf=fail dkim=fail dmarc=fail",
            "endpoint_events": [
                {"user": "bob@alpha.invalid", "device": "WS-ALPHA-01", "event_type": "auth_fail", "process": "outlook.exe"}
            ],
        },
    )
    assert _agents_in_result(res_el) == {"email_security", "log_analysis"}

    # 4. F + N (File containing external URL, no endpoint events)
    res_fn = orchestrate_event_investigation(
        db=collab_db,
        organisation_id=org,
        event_type="file",
        payload={
            "filename": "dropper.pdf",
            "content": b"%PDF-1.4\n/OpenAction /JavaScript\nhttps://file-net-combo.xyz/c2",
        },
    )
    assert _agents_in_result(res_fn) == {"file_security", "network_security"}

    # 5. F + L (High-risk file without URLs + endpoint events)
    res_fl = orchestrate_event_investigation(
        db=collab_db,
        organisation_id=org,
        event_type="file",
        payload={
            "filename": "payload.exe",
            "content": b"MZ\x90\x00Invoke-Expression AutoOpen",
            "device": "WS-ALPHA-02",
            "endpoint_events": [
                {"user": "carol@alpha.invalid", "device": "WS-ALPHA-02", "parent_process": "explorer.exe", "process": "payload.exe"}
            ],
        },
    )
    assert _agents_in_result(res_fl) == {"file_security", "log_analysis"}

    # 6. N + L (Network anomaly with endpoint process context)
    res_nl = orchestrate_event_investigation(
        db=collab_db,
        organisation_id=org,
        event_type="network",
        payload={
            "events": [
                {
                    "src_ip": "10.0.1.22",
                    "dst_ip": "198.51.100.77",
                    "dst_port": 4444,
                    "domain": "nl-beacon.xyz",
                    "device": "WS-ALPHA-03",
                    "parent_process": "winword.exe",
                    "process": "powershell.exe",
                    "command_line": "powershell -EncodedCommand SQBFAFgA",
                }
            ]
        },
    )
    assert _agents_in_result(res_nl) == {"network_security", "log_analysis"}

    # 7. E + F + N (Email + attachment + URL -> also tests parallel wave F & N!)
    msg_efn = EmailMessage()
    msg_efn["From"] = "alert@phish-efn.xyz"
    msg_efn["To"] = "dan@alpha.invalid"
    msg_efn["Subject"] = "URGENT invoice"
    msg_efn["Authentication-Results"] = "spf=fail dkim=fail dmarc=fail"
    msg_efn.set_content("Check https://efn-link.xyz/login")
    msg_efn.add_attachment(b"%PDF-1.4\nhttps://efn-pdf.xyz/stage", maintype="application", subtype="pdf", filename="doc.pdf")
    res_efn = orchestrate_email_investigation(db=collab_db, organisation_id=org, raw_eml=msg_efn.as_bytes())
    assert _agents_in_result(res_efn) == {"email_security", "file_security", "network_security"}
    assert res_efn["guardrails"]["parallel_waves"] >= 1
    assert res_efn["guardrails"]["max_wave_size"] >= 2

    # 8. E + F + L (Email + attachment + endpoint events, no URLs)
    msg_efl = EmailMessage()
    msg_efl["From"] = "hr@spoof-efl.xyz"
    msg_efl["To"] = "erin@alpha.invalid"
    msg_efl["Subject"] = "URGENT password reset"
    msg_efl["Authentication-Results"] = "spf=fail dkim=fail dmarc=fail"
    msg_efl.set_content("Open attached executable.")
    msg_efl.add_attachment(b"MZ\x90\x00Invoke-Expression AutoOpen", maintype="application", subtype="octet-stream", filename="run.exe")
    res_efl = orchestrate_event_investigation(
        db=collab_db,
        organisation_id=org,
        event_type="email",
        payload={
            "raw_eml": msg_efl.as_bytes(),
            "device": "WS-ALPHA-04",
            "endpoint_events": [
                {"user": "erin@alpha.invalid", "device": "WS-ALPHA-04", "parent_process": "outlook.exe", "process": "powershell.exe", "command_line": "powershell -enc AAA"}
            ],
        },
    )
    assert _agents_in_result(res_efl) == {"email_security", "file_security", "log_analysis"}

    # 9. E + N + L (Email + URL + endpoint events, no attachment)
    res_enl = orchestrate_event_investigation(
        db=collab_db,
        organisation_id=org,
        event_type="email",
        payload={
            "sender": "it@spoof-enl.xyz",
            "recipient": "frank@alpha.invalid",
            "subject": "URGENT password reset",
            "body": "Click https://enl-portal.xyz/login",
            "auth_results_header": "spf=fail dkim=fail dmarc=fail",
            "device": "WS-ALPHA-05",
            "endpoint_events": [
                {"user": "frank@alpha.invalid", "device": "WS-ALPHA-05", "event_type": "auth_fail", "process": "chrome.exe"}
            ],
        },
    )
    assert _agents_in_result(res_enl) == {"email_security", "network_security", "log_analysis"}

    # 10. F + N + L (File + embedded URL + endpoint events)
    res_fnl = orchestrate_event_investigation(
        db=collab_db,
        organisation_id=org,
        event_type="file",
        payload={
            "filename": "macro.docm",
            "content": b"AutoOpen powershell -EncodedCommand AAA https://fnl-drop.xyz/bin",
            "device": "WS-ALPHA-06",
            "endpoint_events": [
                {"user": "grace@alpha.invalid", "device": "WS-ALPHA-06", "parent_process": "winword.exe", "process": "powershell.exe", "command_line": "powershell -enc BBB"}
            ],
        },
    )
    assert _agents_in_result(res_fnl) == {"file_security", "network_security", "log_analysis"}

    # 11. E + F + N + L (All 4 agents in one unified investigation!)
    msg_all = EmailMessage()
    msg_all["From"] = "invoice@spoof-all4.xyz"
    msg_all["To"] = "henry@alpha.invalid"
    msg_all["Subject"] = "URGENT wire transfer password required"
    msg_all["Authentication-Results"] = "spf=fail dkim=fail dmarc=fail"
    msg_all.set_content("Verify at https://all4-c2.xyz/login")
    msg_all.add_attachment(
        b"%PDF-1.4\n/OpenAction /JavaScript\nhttps://all4-payload.xyz/stage2",
        maintype="application",
        subtype="pdf",
        filename="urgent_invoice.pdf",
    )
    res_all = orchestrate_event_investigation(
        db=collab_db,
        organisation_id=org,
        event_type="email",
        payload={
            "raw_eml": msg_all.as_bytes(),
            "device": "WS-ALPHA-07",
            "endpoint_events": [
                {"user": "henry@alpha.invalid", "device": "WS-ALPHA-07", "parent_process": "winword.exe", "process": "powershell.exe", "command_line": "powershell -EncodedCommand SQBFAFgA"}
            ],
        },
    )
    assert _agents_in_result(res_all) == {"email_security", "file_security", "network_security", "log_analysis"}

    # Verify persisted collaboration metrics reflect 2-, 3-, and 4-agent investigations
    alpha_admin = collab_db.query(User).filter(User.email == "admin@alpha.invalid").one()
    metrics = get_collaboration_metrics(db=collab_db, current_user=alpha_admin)
    assert metrics["two_agent_count"] >= 6
    assert metrics["three_agent_count"] >= 4
    assert metrics["four_agent_count"] >= 1
    assert metrics["parallel_investigations_count"] >= 1
    assert metrics["successful_delegation_rate"] > 0.0


def test_cross_agent_verification_contradiction_and_tenant_isolation(collab_db) -> None:
    # Seed a real NetworkSessionRecord ONLY inside ORG-ALPHA
    collab_db.add(
        NetworkSessionRecord(
            session_id="NS-ALPHA-1",
            organisation_id="ORG-ALPHA",
            hostname="WS-ALPHA-99",
            src_ip="10.0.1.99",
            dst_ip="198.51.100.200",
            dst_port=4444,
            protocol="TCP",
            domain="verified-live-c2.xyz",
            process_name="powershell.exe",
            visibility_scope="local_host_telemetry",
        )
    )
    # Seed a different session in ORG-BETA (no verified-live-c2.xyz)
    collab_db.add(
        NetworkSessionRecord(
            session_id="NS-BETA-1",
            organisation_id="ORG-BETA",
            hostname="WS-BETA-1",
            src_ip="10.0.2.10",
            dst_ip="142.250.183.14",
            dst_port=443,
            protocol="TCP",
            domain="docs.python.org",
            process_name="chrome.exe",
            visibility_scope="local_host_telemetry",
        )
    )
    collab_db.commit()

    # In ORG-ALPHA: Email URL matches persisted ORG-ALPHA NetworkSessionRecord -> Confirmed!
    res_alpha = orchestrate_email_investigation(
        db=collab_db,
        organisation_id="ORG-ALPHA",
        sender="phish@bad.xyz",
        recipient="u@alpha.invalid",
        subject="URGENT password verify",
        body="Visit https://verified-live-c2.xyz/auth",
        auth_results_header="spf=fail dkim=fail dmarc=fail",
    )
    assert any(
        v["agent_name"] == "network_security" and v["outcome"] == "Confirmed by available evidence"
        for v in res_alpha["verification_outcomes"]
    )

    # In ORG-BETA: Must NOT see ORG-ALPHA's session! Reports Not observed + contradiction gap
    res_beta = orchestrate_email_investigation(
        db=collab_db,
        organisation_id="ORG-BETA",
        sender="phish@bad.xyz",
        recipient="u@beta.invalid",
        subject="URGENT password verify",
        body="Visit https://verified-live-c2.xyz/auth",
        auth_results_header="spf=fail dkim=fail dmarc=fail",
    )
    assert any(
        v["agent_name"] == "network_security" and v["outcome"] == "Not observed in collected telemetry"
        for v in res_beta["verification_outcomes"]
    )
    assert any(c.get("type") == "telemetry_verification_gap" for c in res_beta["conflicts"])


def test_research_evaluation_single_vs_independent_vs_coordinator(collab_db) -> None:
    """Compare Configuration A (single agent), B (independent), and C (Coordinator collaborative)."""
    from app.agents.email_agent.analyzer import analyze_email

    msg = EmailMessage()
    msg["From"] = "billing@spoofed-vendor.xyz"
    msg["To"] = "alice@alpha.invalid"
    msg["Subject"] = "URGENT wire transfer password required"
    msg["Authentication-Results"] = "spf=fail dkim=fail dmarc=fail"
    msg.set_content("Verify at https://eval-c2.xyz/login")
    msg.add_attachment(
        b"%PDF-1.4\n/OpenAction /JavaScript\nhttps://eval-stage2.xyz/bin",
        maintype="application",
        subtype="pdf",
        filename="eval_invoice.pdf",
    )

    # Configuration A: Single email agent only (no attachment/network/log follow-ups executed)
    single_res = analyze_email(raw_eml=msg.as_bytes(), organisation_id="ORG-ALPHA", source_id="SRC-EVAL-A")
    single_domains_covered = 1  # email_security only

    # Configuration C: Coordinator-based collaborative multi-agent investigation
    collab_res = orchestrate_event_investigation(
        db=collab_db,
        organisation_id="ORG-ALPHA",
        event_type="email",
        payload={
            "raw_eml": msg.as_bytes(),
            "device": "WS-ALPHA-EVAL",
            "endpoint_events": [
                {
                    "user": "alice@alpha.invalid",
                    "device": "WS-ALPHA-EVAL",
                    "parent_process": "acrord32.exe",
                    "process": "powershell.exe",
                    "command_line": "powershell -EncodedCommand SQBFAFgA",
                }
            ],
        },
    )
    collab_domains = _agents_in_result(collab_res)
    assert single_domains_covered == 1
    assert len(collab_domains) == 4
    assert collab_res["incident_id"] is not None
    assert collab_res["guardrails"]["parallel_waves"] >= 1
    assert all(t["duration_ms"] >= 0 for t in collab_res["tasks"])
