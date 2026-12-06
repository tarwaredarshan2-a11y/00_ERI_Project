"""Safe labeled evaluation benchmark & collector/isolation verification for ERI."""
from __future__ import annotations

import io
import os
import sys
import zipfile
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ["DATABASE_URL"] = "sqlite:///./test_eval_eri.db"

from app.agents.email_agent.analyzer import analyze_email  # noqa: E402
from app.agents.file_agent.analyzer import analyze_file  # noqa: E402
from app.agents.log_agent.analyzer import analyze_log_events  # noqa: E402
from app.agents.network_agent.analyzer import analyze_network_events  # noqa: E402
from app.api.routes.agents import (  # noqa: E402
    CollectorHeartbeatRequest,
    EndpointTelemetryBatch,
    collector_heartbeat,
    collector_ingest_batch,
)
from app.coordinator.correlation import build_correlation_graph  # noqa: E402
from app.database.seed import seed_database  # noqa: E402
from app.database.session import Base, SessionLocal, engine  # noqa: E402
from app.models.db_models import Organisation  # noqa: E402


@pytest.fixture(scope="module")
def db():
    db_file = Path("test_eval_eri.db")
    if db_file.exists():
        db_file.unlink()
    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    seed_database(session)
    if not session.query(Organisation).filter(Organisation.id == "ORG-001").first():
        session.add(Organisation(id="ORG-001", name="Test Workspace", domain="test.invalid"))
        session.commit()
    yield session
    session.close()
    engine.dispose()
    if db_file.exists():
        db_file.unlink()


def _metrics(y_true: list[bool], y_pred: list[bool]) -> dict[str, float]:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t and p)
    fp = sum(1 for t, p in zip(y_true, y_pred) if not t and p)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t and not p)
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3)}


def test_labeled_benchmark_across_four_agents() -> None:
    # 1. Email benchmark (3 malicious, 3 benign)
    email_cases = [
        (True, {"sender": "ceo@vendor-verify.xyz", "subject": "URGENT wire transfer", "body": "Verify at https://login-verify.xyz/auth", "auth_results_header": "spf=fail dkim=fail dmarc=fail"}),
        (True, {"sender": "it@support-security.com", "subject": "Password expires today", "body": "Confirm credentials at http://192.168.1.50/login", "auth_results_header": "spf=fail dkim=none dmarc=fail"}),
        (True, {"sender": "billing@pay-confirm-portal.com", "subject": "Overdue invoice", "body": "Click https://bit.ly/3xFake to update bank details", "auth_results_header": "spf=softfail dkim=fail dmarc=fail"}),
        (False, {"sender": "hr@acme-sme.local", "subject": "Weekly team lunch", "body": "See you at 12:30 in Cafeteria B.", "auth_results_header": "spf=pass dkim=pass dmarc=pass"}),
        (False, {"sender": "noreply@github.com", "subject": "Pull request merged", "body": "PR #42 was merged into main.", "auth_results_header": "spf=pass dkim=pass dmarc=pass"}),
        (False, {"sender": "alerts@university.edu", "subject": "Lab schedule", "body": "Friday lab is in Room 204.", "auth_results_header": "spf=pass dkim=pass dmarc=pass"}),
    ]
    e_pred = [
        analyze_email(**c[1], organisation_id="ORG-001")["finding"].severity
        in {"medium", "high", "critical"}
        for c in email_cases
    ]
    e_metrics = _metrics([c[0] for c in email_cases], e_pred)
    assert e_metrics["f1"] == 1.0

    # 2. File benchmark (2 malicious, 2 benign)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("readme.txt", "safe archive content")
    file_cases = [
        (True, "invoice.pdf", b"MZ\x90\x00fake-pe-header"),
        (True, "payload.pdf", b"%PDF-1.4\n/OpenAction /JavaScript\nhttps://evil-test.xyz/a"),
        (False, "notes.txt", b"Meeting notes for Tuesday standup."),
        (False, "docs.zip", buf.getvalue()),
    ]
    f_pred = [
        analyze_file(fn, data, organisation_id="ORG-001")["finding"].severity
        in {"medium", "high", "critical"}
        for _, fn, data in file_cases
    ]
    f_metrics = _metrics([c[0] for c in file_cases], f_pred)
    assert f_metrics["f1"] == 1.0

    # 3. Network benchmark (2 malicious, 2 benign)
    net_cases = [
        (True, [{"src_ip": "10.0.0.5", "dst_ip": "185.220.101.7", "dst_port": 4444, "domain": "c2-node.xyz", "connections": 12, "interval_seconds": 300}]),
        (True, [{"src_ip": "10.0.0.6", "dst_ip": "198.51.100.20", "dst_port": 443, "domain": "x9k2m8q4z7w1p5r3t6v0b2n8c4l9j1h7.top"}]),
        (False, [{"src_ip": "10.0.0.5", "dst_ip": "140.82.121.4", "dst_port": 443, "domain": "github.com"}]),
        (False, [{"src_ip": "10.0.0.8", "dst_ip": "1.1.1.1", "dst_port": 443, "domain": "cloudflare.com"}]),
    ]
    n_pred = [
        analyze_network_events(ev, organisation_id="ORG-001")["finding"].severity
        in {"medium", "high", "critical"}
        for _, ev in net_cases
    ]
    n_metrics = _metrics([c[0] for c in net_cases], n_pred)
    assert n_metrics["f1"] == 1.0

    # 4. Log benchmark (2 malicious, 2 benign)
    log_cases = [
        (True, [{"user": "u1", "device": "PC-1", "parent_process": "winword.exe", "process": "powershell.exe", "command_line": "powershell -EncodedCommand SQBFAFgA"}]),
        (True, [{"user": "u2", "device": "PC-2", "event_type": "auth_fail"}] * 3 + [{"user": "u2", "device": "PC-2", "event_type": "auth_success"}]),
        (False, [{"user": "u1", "device": "PC-1", "parent_process": "explorer.exe", "process": "notepad.exe", "command_line": "notepad.exe notes.txt"}]),
        (False, [{"user": "u3", "device": "PC-3", "event_type": "auth_success", "process": "chrome.exe"}]),
    ]
    l_pred = [
        analyze_log_events(ev, organisation_id="ORG-001")["finding"].severity
        in {"medium", "high", "critical"}
        for _, ev in log_cases
    ]
    l_metrics = _metrics([c[0] for c in log_cases], l_pred)
    assert l_metrics["f1"] == 1.0
    print(f"\n[EVAL] Email={e_metrics} File={f_metrics} Network={n_metrics} Log={l_metrics}")


def test_collector_heartbeat_ingest_and_graph_isolation(db) -> None:
    hb = collector_heartbeat(
        CollectorHeartbeatRequest(device_id="DEV-TEST-01", hostname="PC-TEST-01", os="Windows 11", ip_address="10.0.0.99"),
        db=db,
        organisation_id="ORG-001",
    )
    assert hb["status"] == "online"

    ing = collector_ingest_batch(
        EndpointTelemetryBatch(
            device_id="DEV-TEST-01",
            hostname="PC-TEST-01",
            log_events=[{"user": "alice@acme-sme.local", "device": "PC-TEST-01", "parent_process": "winword.exe", "process": "powershell.exe", "command_line": "powershell -EncodedCommand AAAA"}],
            network_events=[{"src_ip": "10.0.0.99", "dst_ip": "185.220.101.7", "dst_port": 4444, "domain": "collector-test.xyz"}],
        ),
        db=db,
        organisation_id="ORG-001",
    )
    assert len(ing["findings_created"]) == 2

    # Verify multi-tenant graph isolation: ORG-OTHER should see 0 nodes
    other_graph = build_correlation_graph(db, organisation_id="ORG-OTHER")
    assert len(other_graph["nodes"]) == 0


def test_email_attachment_auto_handoff_and_combined_incident(db) -> None:
    from email.message import EmailMessage
    from app.coordinator.orchestrator import orchestrate_email_investigation
    from app.models.db_models import EvidenceRecord

    msg = EmailMessage()
    msg["From"] = "billing@spoofed-vendor.xyz"
    msg["To"] = "alice@acme-sme.local"
    msg["Subject"] = "URGENT: Invoice attached"
    msg["Authentication-Results"] = "spf=fail dkim=fail dmarc=fail"
    msg.set_content("Please review the attached invoice and verify at https://evil-att-test.xyz/login")
    msg.add_attachment(
        b"%PDF-1.4\n/OpenAction /JavaScript\nhttps://evil-att-test.xyz/payload",
        maintype="application",
        subtype="pdf",
        filename="invoice.pdf",
    )

    res = orchestrate_email_investigation(db=db, organisation_id="ORG-001", raw_eml=msg.as_bytes())
    assert res["incident_id"] is not None
    assert any(t["from_agent"] == "email_security" and t["to_agent"] == "file_security" and t["status"] == "completed" for t in res["comm_trace"])
    inc_evidence = db.query(EvidenceRecord).filter(EvidenceRecord.incident_id == res["incident_id"]).all()
    agents_in_incident = {e.agent_name for e in inc_evidence}
    assert {"email_security", "file_security"}.issubset(agents_in_incident)
