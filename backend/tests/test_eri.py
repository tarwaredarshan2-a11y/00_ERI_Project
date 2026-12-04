"""End-to-end backend tests for ERI specialist agents, coordinator, and API routes."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ["DATABASE_URL"] = "sqlite:///./test_eri.db"

from app.database.session import engine  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="module")
def client():
    db_file = Path("test_eri.db")
    if db_file.exists():
        db_file.unlink()
    with TestClient(app) as c:
        yield c
    engine.dispose()
    if db_file.exists():
        db_file.unlink()


def _auth_headers(client: TestClient) -> dict[str, str]:
    resp = client.post(
        "/api/auth/login",
        json={"email": "admin@eri-sec.local", "password": "ERI-Admin-2026!"},
    )
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_health_and_overview(client: TestClient) -> None:
    assert client.get("/health").json()["status"] == "ok"
    headers = _auth_headers(client)
    ov = client.get("/api/overview", headers=headers)
    assert ov.status_code == 200
    data = ov.json()
    assert data["kpis"]["total_agents"] == 4
    assert data["kpis"]["monitored_endpoints"] == 30
    assert len(data["recent_incidents"]) >= 1


def test_incident_detail_and_export(client: TestClient) -> None:
    headers = _auth_headers(client)
    res = client.get("/api/incidents/INC-2026-001", headers=headers)
    assert res.status_code == 200
    detail = res.json()
    assert detail["incident_id"] == "INC-2026-001"
    assert len(detail["evidence"]) == 4

    exp = client.get("/api/incidents/INC-2026-001/export", headers=headers)
    assert exp.status_code == 200
    assert "INC-2026-001" in exp.text


def test_four_agents_and_cross_agent_correlation(client: TestClient) -> None:
    headers = _auth_headers(client)

    # 1. Email Agent detects BEC + suspicious URL domain
    email_res = client.post(
        "/api/agents/email/analyze",
        headers=headers,
        data={
            "sender": "billing@spoofed-vendor.xyz",
            "recipient": "target-user@acme-sme.local",
            "subject": "URGENT wire transfer required",
            "body": "Please verify your account at https://evil-correlate-test.xyz/login",
            "auth_results_header": "spf=fail dkim=fail dmarc=fail",
        },
    )
    assert email_res.status_code == 200
    assert email_res.json()["finding"]["severity"] == "high"

    # 2. Network Agent observes connection to the exact same extracted domain
    net_res = client.post(
        "/api/agents/network/analyze",
        headers=headers,
        json={
            "events": [
                {
                    "src_ip": "10.20.4.55",
                    "dst_ip": "198.51.100.77",
                    "dst_port": 4444,
                    "domain": "evil-correlate-test.xyz",
                    "bytes_out": 2048,
                }
            ]
        },
    )
    assert net_res.status_code == 200
    # Should correlate with the email finding into an incident!
    assert net_res.json()["incident_id"] is not None

    # 3. File Agent inspects a PDF-like payload with embedded JS
    file_res = client.post(
        "/api/agents/file/analyze",
        headers=headers,
        files={"file": ("sample.pdf", b"%PDF-1.4\n/OpenAction /JavaScript\nhttps://evil-correlate-test.xyz/payload", "application/pdf")},
    )
    assert file_res.status_code == 200
    assert file_res.json()["file_details"]["detected_mime"] == "application/pdf"

    # 4. Log Agent detects encoded PowerShell
    log_res = client.post(
        "/api/agents/log/analyze",
        headers=headers,
        json={
            "events": [
                {
                    "user": "target-user@acme-sme.local",
                    "device": "WS-ACME-09",
                    "parent_process": "winword.exe",
                    "process": "powershell.exe",
                    "command_line": "powershell.exe -EncodedCommand SQBFAFgA",
                }
            ]
        },
    )
    assert log_res.status_code == 200
    assert log_res.json()["finding"]["severity"] == "high"

    # 5. Correlation graph includes observed vs inferred edges
    graph_res = client.get("/api/correlation-graph", headers=headers)
    assert graph_res.status_code == 200
    graph = graph_res.json()
    assert len(graph["nodes"]) > 0
    assert len(graph["edges"]) > 0
