"""Direct synchronous verification tests for ERI core cybersecurity engines and routes."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ["DATABASE_URL"] = "sqlite:///./test_core_eri.db"

from app.agents.email_agent.analyzer import analyze_email  # noqa: E402
from app.api.routes.auth import (  # noqa: E402
    create_invite,
    decide_access_request,
    list_access_requests,
    login,
    request_access,
    update_user_access,
    verify_email_otp,
)
from app.core.security import hash_password  # noqa: E402
from app.api.routes.incidents import get_incident_detail  # noqa: E402
from app.collectors.local_collectors import get_collector_capabilities, ingest_zeek_lines  # noqa: E402
from app.coordinator.correlation import build_correlation_graph, explain_incident_correlations  # noqa: E402
from app.coordinator.orchestrator import MAX_FOLLOWUP_INDICATORS, orchestrate_email_investigation  # noqa: E402
from app.coordinator.risk import calculate_incident_risk  # noqa: E402
from app.database.seed import seed_database  # noqa: E402
from app.database.migrations import run_migrations  # noqa: E402
from app.database.session import SessionLocal, engine  # noqa: E402
from app.models.db_models import EvidenceRecord, User  # noqa: E402
from app.schemas.auth import (  # noqa: E402
    AccessDecisionRequest,
    AccessRequestCreate,
    InviteCreateRequest,
    LoginRequest,
    OtpVerifyRequest,
    UserAccessUpdateRequest,
)


@pytest.fixture(scope="module")
def db():
    db_file = Path("test_core_eri.db")
    if db_file.exists():
        db_file.unlink()
    run_migrations(engine)
    session = SessionLocal()
    seed_database(session, include_replay_data=True)
    for email, name, role in (
        ("admin@eri-sec.local", "Test Admin", "admin"),
        ("analyst@eri-sec.local", "Test Analyst", "analyst"),
    ):
        if not session.query(User).filter(User.email == email).first():
            session.add(
                User(
                    email=email,
                    full_name=name,
                    password_hash=hash_password("test-user-password"),
                    role=role,
                    organisation_id="ORG-001",
                    is_active=True,
                )
            )
    session.commit()
    yield session
    session.close()
    engine.dispose()
    if db_file.exists():
        db_file.unlink()


def test_email_auth_distinguishes_reported_vs_independent() -> None:
    res = analyze_email(
        sender="ceo@vendor-spoof.xyz",
        recipient="finance@acme-sme.local",
        subject="URGENT wire transfer",
        body="Click https://evil-auth-test.xyz/login",
        auth_results_header="spf=fail dkim=fail dmarc=fail",
        organisation_id="ORG-001",
    )
    details = res["email_details"]
    assert details["reported_auth_results"]["spf"] == "Fail"
    assert details["independent_verification"]["spf_dns_verified"] is False
    assert details["independent_verification"]["dkim_crypto_verified"] is False
    assert details["risk_score"] >= 50
    assert details["recommended_action"] in {"WARN", "QUARANTINE"}
    assert set(details["component_scores"].keys()) == {"sender", "url", "content", "attachment"}
    assert any("reported, not independently cryptographically verified" in lim for lim in res["finding"].limitations)


def test_network_7step_investigation_and_mitre_context() -> None:
    from app.agents.network_agent.analyzer import MAX_STEPS, analyze_network_events

    res = analyze_network_events(
        events=[
            {
                "src_ip": "192.168.1.24",
                "dst_ip": "185.220.101.7",
                "dst_port": 4444,
                "connections": 12,
                "interval_seconds": 300,
                "domain": "c2-beacon-test.xyz",
                "bytes_out": 2048,
            }
        ],
        organisation_id="ORG-001",
    )
    assert len(res["investigation_trace"]) <= MAX_STEPS
    assert res["soc_report"]["affected_host"] == "192.168.1.24"
    assert len(res["soc_report"]["mitre_context"]) >= 1


def test_transparent_risk_and_correlation_explanations(db) -> None:
    admin = db.query(User).filter(User.email == "admin@eri-sec.local").first()
    detail = get_incident_detail("INC-2026-001", db=db, current_user=admin)
    assert detail.risk_score is not None and detail.risk_score > 0
    assert detail.risk_breakdown["severity_weight"] > 0
    assert len(detail.correlation_explanations) >= 1

    ev_rows = db.query(EvidenceRecord).filter(EvidenceRecord.incident_id == "INC-2026-001").all()
    risk = calculate_incident_risk(ev_rows)
    assert risk["risk_level"] in {"medium", "high", "critical"}
    explanations = explain_incident_correlations(ev_rows)
    assert any(e["link_kind"] in {"observed", "inferred"} for e in explanations)


def test_bounded_orchestration_limits_and_deduplication(db) -> None:
    # Provide 5 URLs (including 1 duplicate and 1 internal .local) -> max 3 external domains should run
    result = orchestrate_email_investigation(
        db=db,
        organisation_id="ORG-001",
        sender="attacker@evil-mail.xyz",
        recipient="victim@acme-sme.local",
        subject="URGENT password reset",
        body=(
            "https://d1.xyz/a https://d2.xyz/b https://d3.xyz/c https://d4.xyz/d "
            "https://d1.xyz/dup https://intranet.acme-sme.local/home"
        ),
        auth_results_header="spf=fail dkim=fail dmarc=fail",
    )
    statuses = [t["status"] for t in result["comm_trace"]]
    assert "deduplicated" in statuses
    assert "skipped_invalid" in statuses
    assert "skipped_limit" in statuses
    assert result["guardrails"]["max_followup_indicators"] == MAX_FOLLOWUP_INDICATORS
    assert result["incident_id"] is not None

    graph = build_correlation_graph(db, incident_id=result["incident_id"])
    assert len(graph["nodes"]) > 0
    assert all("reason" in e for e in graph["edges"])


def test_collectors_and_zeek_adapter(db) -> None:
    from app.collectors.local_collectors import run_all_collectors

    caps = get_collector_capabilities()
    assert len(caps["collectors"]) == 4
    run_res = run_all_collectors(db, organisation_id="ORG-001")
    assert "imap_email_poller" in run_res["results"]
    assert "host_network_snapshot" in run_res["results"]

    zeek_res = ingest_zeek_lines(
        db=db,
        lines=["10.20.4.55\t198.51.100.88\t4444\tzeek-c2-test.xyz\t4096"],
        organisation_id="ORG-001",
    )
    assert zeek_res["events_parsed"] == 1
    assert zeek_res["finding"]["agent_name"] == "network_security"


def test_access_request_approval_flow_direct(db) -> None:
    req = request_access(
        AccessRequestCreate(
            email="soc.new@acme-sme.local",
            full_name="SOC Newcomer",
            password="StrongPassword123!",
            request_type="join_org",
            organisation_id="ORG-001",
            department="SOC",
        ),
        db=db,
    )
    admin = db.query(User).filter(User.email == "admin@eri-sec.local").first()
    pending = list_access_requests(db=db, current_user=admin)
    assert req.dev_otp_preview
    assert verify_email_otp(
        OtpVerifyRequest(request_id=req.id, otp_code=req.dev_otp_preview),
        db=db,
    ).email_verified
    assert any(r.id == req.id and r.status == "pending_approval" for r in pending)

    approved = decide_access_request(
        request_id=req.id,
        payload=AccessDecisionRequest(decision="approve", role="analyst"),
        db=db,
        current_user=admin,
    )
    assert approved.status == "approved"
    tok = login(LoginRequest(email="soc.new@acme-sme.local", password="StrongPassword123!"), db=db)
    assert tok.access_token


def test_email_otp_invite_and_access_revoke(db) -> None:
    admin = db.query(User).filter(User.email == "admin@eri-sec.local").first()
    inv = create_invite(InviteCreateRequest(email="invited.user@acme-sme.local", role="analyst"), db=db, current_user=admin)
    assert inv.email == "invited.user@acme-sme.local"

    req = request_access(
        AccessRequestCreate(
            email="invited.user@acme-sme.local",
            full_name="Invited Analyst",
            password="StrongPassword123!",
            request_type="join_org",
            organisation_id="ORG-001",
            department="SOC",
        ),
        db=db,
    )
    assert req.dev_otp_preview is not None
    ver = verify_email_otp(OtpVerifyRequest(request_id=req.id, otp_code=req.dev_otp_preview), db=db)
    assert ver.email_verified is True
    assert ver.auto_approved is True

    tok = login(LoginRequest(email="invited.user@acme-sme.local", password="StrongPassword123!"), db=db)
    assert tok.access_token

    # Admin revokes website access
    invited_user = db.query(User).filter(User.email == "invited.user@acme-sme.local").first()
    update_user_access(invited_user.id, UserAccessUpdateRequest(is_active=False), db=db, current_user=admin)
    with pytest.raises(Exception):
        login(LoginRequest(email="invited.user@acme-sme.local", password="StrongPassword123!"), db=db)
