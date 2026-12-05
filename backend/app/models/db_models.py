"""SQLAlchemy ORM models for ERI."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.session import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Organisation(Base):
    __tablename__ = "organisations"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    domain: Mapped[str] = mapped_column(String(120), nullable=False)
    settings_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(160), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="analyst")
    organisation_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("organisations.id"), default="ORG-001"
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class AgentStatusRecord(Base):
    __tablename__ = "agent_statuses"

    agent_name: Mapped[str] = mapped_column(String(64), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(100), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="active")
    last_heartbeat: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    tasks_completed: Mapped[int] = mapped_column(Integer, default=0)
    failed_tasks: Mapped[int] = mapped_column(Integer, default=0)
    avg_processing_ms: Mapped[int] = mapped_column(Integer, default=0)
    cpu_pct: Mapped[float] = mapped_column(Float, default=4.0)
    mem_mb: Mapped[float] = mapped_column(Float, default=96.0)
    recent_errors_json: Mapped[str] = mapped_column(Text, default="[]")


class IncidentRecord(Base):
    __tablename__ = "incidents"

    incident_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    organisation_id: Mapped[str] = mapped_column(
        String(32), ForeignKey("organisations.id"), default="ORG-001"
    )
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    category: Mapped[str] = mapped_column(String(80), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="medium")
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    confidence_method: Mapped[str] = mapped_column(String(120), default="deterministic_entity_match")
    status: Mapped[str] = mapped_column(String(40), default="new")
    affected_entity: Mapped[str] = mapped_column(String(160), default="unknown")
    assigned_analyst: Mapped[str | None] = mapped_column(String(120), nullable=True)
    related_agents_json: Mapped[str] = mapped_column(Text, default="[]")
    summary_what: Mapped[str] = mapped_column(Text, default="")
    summary_why: Mapped[str] = mapped_column(Text, default="")
    summary_assets: Mapped[str] = mapped_column(Text, default="")
    summary_confirmed: Mapped[str] = mapped_column(Text, default="")
    summary_uncertain: Mapped[str] = mapped_column(Text, default="")
    recommended_actions_json: Mapped[str] = mapped_column(Text, default="[]")
    audit_history_json: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class EvidenceRecord(Base):
    __tablename__ = "evidence"

    evidence_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    agent_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    organisation_id: Mapped[str] = mapped_column(String(32), default="ORG-001")
    source_id: Mapped[str] = mapped_column(String(64), default="SRC-MANUAL")
    finding_type: Mapped[str] = mapped_column(String(80), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="informational")
    confidence: Mapped[str] = mapped_column(String(24), default="medium")
    confidence_method: Mapped[str] = mapped_column(String(120), default="rule_based")
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="")
    raw_excerpt: Mapped[str] = mapped_column(Text, default="")
    entities_json: Mapped[str] = mapped_column(Text, default="{}")
    limitations_json: Mapped[str] = mapped_column(Text, default="[]")
    method: Mapped[str] = mapped_column(String(120), default="deterministic")
    hash_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    incident_id: Mapped[str | None] = mapped_column(
        String(32), ForeignKey("incidents.incident_id"), nullable=True, index=True
    )
    schema_version: Mapped[str] = mapped_column(String(16), default="1.0")


class EndpointDeviceRecord(Base):
    __tablename__ = "endpoint_devices"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(120), nullable=False)
    os: Mapped[str] = mapped_column(String(80), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    user_email: Mapped[str] = mapped_column(String(160), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="online")
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    organisation_id: Mapped[str] = mapped_column(String(32), default="ORG-001")


class IntegrationRecord(Base):
    __tablename__ = "integrations"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    category: Mapped[str] = mapped_column(String(48), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="disconnected")
    last_sync: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    permissions_json: Mapped[str] = mapped_column(Text, default="[]")
    config_json: Mapped[str] = mapped_column(Text, default="{}")


class AccessRequest(Base):
    __tablename__ = "access_requests"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    email: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    request_type: Mapped[str] = mapped_column(String(24), default="join_org")
    organisation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    requested_org_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    requested_org_domain: Mapped[str | None] = mapped_column(String(120), nullable=True)
    department: Mapped[str] = mapped_column(String(80), default="Security Operations")
    justification: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(24), default="pending")
    reviewed_by: Mapped[str | None] = mapped_column(String(160), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AgentCommLog(Base):
    __tablename__ = "agent_comm_logs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    orchestration_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    organisation_id: Mapped[str] = mapped_column(String(32), default="ORG-001", index=True)
    step_order: Mapped[int] = mapped_column(Integer, default=1)
    from_agent: Mapped[str] = mapped_column(String(64), nullable=False)
    to_agent: Mapped[str] = mapped_column(String(64), nullable=False)
    indicator_type: Mapped[str] = mapped_column(String(32), nullable=False)
    indicator_value: Mapped[str] = mapped_column(String(240), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, default="")
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class EmailOtpRecord(Base):
    __tablename__ = "email_otps"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    request_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    otp_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    delivery_mode: Mapped[str] = mapped_column(String(32), default="local_dev_preview")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class AllowedEmailInvite(Base):
    __tablename__ = "allowed_email_invites"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    email: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    organisation_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(32), default="analyst")
    invited_by: Mapped[str] = mapped_column(String(160), nullable=False)
    used: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
