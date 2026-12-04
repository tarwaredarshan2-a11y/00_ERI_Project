"""End-to-end backend tests for ERI specialist agents, coordinator, and API routes."""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import httpx
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ["DATABASE_URL"] = "sqlite:///./test_eri.db"

from app.database.seed import seed_database  # noqa: E402
from app.database.session import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402


class _ASGIClient:
    """Synchronous wrapper over httpx.ASGITransport to avoid Starlette BlockingPortal hangs."""

    def request(self, method: str, url: str, **kwargs) -> httpx.Response:
        async def _send() -> httpx.Response:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://testserver",
            ) as ac:
                return await ac.request(method, url, **kwargs)

        return asyncio.run(_send())

    def get(self, url: str, **kwargs) -> httpx.Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> httpx.Response:
        return self.request("POST", url, **kwargs)

    def patch(self, url: str, **kwargs) -> httpx.Response:
        return self.request("PATCH", url, **kwargs)


@pytest.fixture(scope="module")
def client():
    db_file = Path("test_eri.db")
    if db_file.exists():
        db_file.unlink()
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    yield _ASGIClient()
    engine.dispose()
    if db_file.exists():
        db_file.unlink()


def _auth_headers(client: _ASGIClient) -> dict[str, str]:
    resp = client.post(
        "/api/auth/login",
        json={"email": "admin@eri-sec.local", "password": "ERI-Admin-2026!"},
    )
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_health_and_overview(client: _ASGIClient) -> None:
    assert client.get("/health").json()["status"] == "ok"
    headers = _auth_headers(client)
    ov = client.get("/api/overview", headers=headers)
    assert ov.status_code == 200
    data = ov.json()
    assert data["kpis"]["total_agents"] == 4
    assert data["kpis"]["monitored_endpoints"] == 30
    assert len(data["recent_incidents"]) >= 1


def test_incident_detail_and_export(client: _ASGIClient) -> None:
    headers = _auth_headers(client)
    res = client.get("/api/incidents/INC-2026-001", headers=headers)
    assert res.status_code == 200
    detail = res.json()
    assert detail["incident_id"] == "INC-2026-001"
    assert len(detail["evidence"]) == 4

    exp = client.get("/api/incidents/INC-2026-001/export", headers=headers)
    assert exp.status_code == 200
    assert "INC-2026-001" in exp.text


def test_four_agents_and_cross_agent_correlation(client: _ASGIClient) -> None:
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


def test_email_validation_and_access_request_flow(client: _ASGIClient) -> None:
    # 1. Invalid email format is rejected
    bad_login = client.post("/api/auth/login", json={"email": "not-an-email", "password": "secret"})
    assert bad_login.status_code == 422

    # 2. Public organisations endpoint lists ORG-001
    orgs_res = client.get("/api/auth/organisations")
    assert orgs_res.status_code == 200
    assert any(o["id"] == "ORG-001" for o in orgs_res.json())

    # 3. User requests access to join ORG-001
    req_res = client.post(
        "/api/auth/request-access",
        json={
            "email": "new.analyst@acme-sme.local",
            "full_name": "New Analyst",
            "password": "StrongPassword123!",
            "request_type": "join_org",
            "organisation_id": "ORG-001",
            "department": "SOC Tier 1",
            "justification": "Joining SOC team",
        },
    )
    assert req_res.status_code == 201
    req_id = req_res.json()["id"]

    # 4. Pending user is blocked from login until approved
    pending_login = client.post(
        "/api/auth/login",
        json={"email": "new.analyst@acme-sme.local", "password": "StrongPassword123!"},
    )
    assert pending_login.status_code == 403

    # 5. Admin lists and approves the request
    headers = _auth_headers(client)
    list_res = client.get("/api/auth/access-requests", headers=headers)
    assert list_res.status_code == 200
    assert any(r["id"] == req_id and r["status"] == "pending" for r in list_res.json())

    approve_res = client.post(
        f"/api/auth/access-requests/{req_id}/decision",
        headers=headers,
        json={"decision": "approve", "role": "analyst"},
    )
    assert approve_res.status_code == 200
    assert approve_res.json()["status"] == "approved"

    # 6. Approved user can now sign in
    ok_login = client.post(
        "/api/auth/login",
        json={"email": "new.analyst@acme-sme.local", "password": "StrongPassword123!"},
    )
    assert ok_login.status_code == 200
    assert ok_login.json()["user"]["organisation_id"] == "ORG-001"

    # 7. Requesting a new organisation and approving it creates a separate org admin
    new_org_req = client.post(
        "/api/auth/request-access",
        json={
            "email": "lead@finserve.com",
            "full_name": "FinServe Lead",
            "password": "StrongPassword123!",
            "request_type": "create_org",
            "requested_org_name": "FinServe Corp",
            "requested_org_domain": "finserve.com",
            "department": "Cyber Defence",
        },
    )
    assert new_org_req.status_code == 201
    org_req_id = new_org_req.json()["id"]

    org_approve = client.post(
        f"/api/auth/access-requests/{org_req_id}/decision",
        headers=headers,
        json={"decision": "approve"},
    )
    assert org_approve.status_code == 200
    created_org_id = org_approve.json()["organisation_id"]
    assert created_org_id and created_org_id != "ORG-001"

    org_login = client.post(
        "/api/auth/login",
        json={"email": "lead@finserve.com", "password": "StrongPassword123!"},
    )
    assert org_login.status_code == 200
    assert org_login.json()["user"]["role"] == "admin"
    assert org_login.json()["user"]["organisation_id"] == created_org_id
