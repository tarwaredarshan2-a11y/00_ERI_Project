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
    investigation_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    resolution_summary: Mapped[str] = mapped_column(Text, default="")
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
    investigation_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    task_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    analysis_status: Mapped[str] = mapped_column(String(32), default="completed")
    data_origin: Mapped[str] = mapped_column(String(32), default="LIVE_DATA")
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


class InvestigationRecord(Base):
    __tablename__ = "investigations"

    investigation_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    organisation_id: Mapped[str] = mapped_column(String(32), default="ORG-001", index=True)
    incident_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    orchestration_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    status: Mapped[str] = mapped_column(String(40), default="NEW", index=True)
    analysis_verdict: Mapped[str] = mapped_column(String(32), default="completed")
    initial_event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    initial_event_json: Mapped[str] = mapped_column(Text, default="{}")
    indicators_json: Mapped[str] = mapped_column(Text, default="[]")
    missing_telemetry_json: Mapped[str] = mapped_column(Text, default="[]")
    conflicting_findings_json: Mapped[str] = mapped_column(Text, default="[]")
    completion_checks_json: Mapped[str] = mapped_column(Text, default="{}")
    guardrails_json: Mapped[str] = mapped_column(Text, default="{}")
    summary: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class SecurityEventRecord(Base):
    __tablename__ = "security_events"

    event_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    investigation_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    organisation_id: Mapped[str] = mapped_column(String(32), default="ORG-001", index=True)
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    source_id: Mapped[str] = mapped_column(String(64), default="SRC-MANUAL")
    source_type: Mapped[str] = mapped_column(String(48), default="manual_submission")
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    payload_json: Mapped[str] = mapped_column(Text, default="{}")
    indicators_json: Mapped[str] = mapped_column(Text, default="[]")
    metadata_json: Mapped[str] = mapped_column(Text, default="{}")
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class AgentTaskProposalRecord(Base):
    __tablename__ = "agent_task_proposals"

    proposal_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    investigation_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    organisation_id: Mapped[str] = mapped_column(String(32), default="ORG-001", index=True)
    from_agent: Mapped[str] = mapped_column(String(64), nullable=False)
    target_agent: Mapped[str] = mapped_column(String(64), nullable=False)
    indicator_type: Mapped[str] = mapped_column(String(48), nullable=False)
    indicator_value: Mapped[str] = mapped_column(String(240), nullable=False)
    reason: Mapped[str] = mapped_column(Text, default="")
    priority: Mapped[str] = mapped_column(String(24), default="medium")
    depth: Mapped[int] = mapped_column(Integer, default=1)
    payload_json: Mapped[str] = mapped_column(Text, default="{}")
    validation_status: Mapped[str] = mapped_column(String(40), default="pending")
    validation_reason: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class AgentTaskRecord(Base):
    __tablename__ = "agent_tasks"

    task_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    investigation_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    organisation_id: Mapped[str] = mapped_column(String(32), default="ORG-001", index=True)
    proposal_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    agent_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    task_type: Mapped[str] = mapped_column(String(64), nullable=False)
    indicator_type: Mapped[str] = mapped_column(String(48), default="")
    indicator_value: Mapped[str] = mapped_column(String(240), default="")
    priority: Mapped[str] = mapped_column(String(24), default="medium")
    depth: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(32), default="pending", index=True)
    payload_json: Mapped[str] = mapped_column(Text, default="{}")
    result_finding_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AgentMessageRecord(Base):
    __tablename__ = "agent_messages"

    message_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    investigation_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    organisation_id: Mapped[str] = mapped_column(String(32), default="ORG-001", index=True)
    from_agent: Mapped[str] = mapped_column(String(64), nullable=False)
    to_agent: Mapped[str] = mapped_column(String(64), nullable=False)
    message_type: Mapped[str] = mapped_column(String(48), nullable=False)
    task_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    content_json: Mapped[str] = mapped_column(Text, default="{}")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class EvidenceLinkRecord(Base):
    __tablename__ = "evidence_links"

    link_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    organisation_id: Mapped[str] = mapped_column(String(32), default="ORG-001", index=True)
    investigation_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    incident_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    source_node: Mapped[str] = mapped_column(String(160), nullable=False)
    target_node: Mapped[str] = mapped_column(String(160), nullable=False)
    relationship_type: Mapped[str] = mapped_column(String(64), nullable=False)
    link_kind: Mapped[str] = mapped_column(String(24), default="observed")
    confidence: Mapped[float] = mapped_column(Float, default=0.85)
    reason: Mapped[str] = mapped_column(Text, default="")
    source_finding_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ResponseActionRecord(Base):
    __tablename__ = "response_actions"

    action_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    organisation_id: Mapped[str] = mapped_column(String(32), default="ORG-001", index=True)
    investigation_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    incident_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    target: Mapped[str] = mapped_column(String(240), default="")
    priority: Mapped[str] = mapped_column(String(24), default="medium")
    risk_impact: Mapped[str] = mapped_column(String(24), default="medium")
    reason: Mapped[str] = mapped_column(Text, default="")
    expected_impact: Mapped[str] = mapped_column(Text, default="")
    rollback_guidance: Mapped[str] = mapped_column(Text, default="")
    approval_required: Mapped[bool] = mapped_column(Boolean, default=True)
    required_role: Mapped[str] = mapped_column(String(32), default="admin")
    approval_status: Mapped[str] = mapped_column(String(32), default="pending_approval")
    approved_by: Mapped[str | None] = mapped_column(String(160), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    dry_run: Mapped[bool] = mapped_column(Boolean, default=True)
    execution_status: Mapped[str] = mapped_column(String(32), default="not_executed")
    execution_result: Mapped[str] = mapped_column(Text, default="")
    verification_status: Mapped[str] = mapped_column(String(32), default="unverified")
    verification_details: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class AuditEventRecord(Base):
    __tablename__ = "audit_events"

    audit_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    organisation_id: Mapped[str] = mapped_column(String(32), default="ORG-001", index=True)
    investigation_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    incident_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    actor: Mapped[str] = mapped_column(String(120), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    details: Mapped[str] = mapped_column(Text, default="")
    metadata_json: Mapped[str] = mapped_column(Text, default="{}")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class NetworkInterfaceRecord(Base):
    __tablename__ = "network_interfaces"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    organisation_id: Mapped[str] = mapped_column(String(32), default="ORG-001", index=True)
    hostname: Mapped[str] = mapped_column(String(120), nullable=False)
    interface_name: Mapped[str] = mapped_column(String(120), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    subnet_prefix: Mapped[str] = mapped_column(String(64), default="")
    gateway: Mapped[str] = mapped_column(String(64), default="")
    status: Mapped[str] = mapped_column(String(24), default="up")
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class NetworkSessionRecord(Base):
    __tablename__ = "network_sessions"

    session_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    organisation_id: Mapped[str] = mapped_column(String(32), default="ORG-001", index=True)
    hostname: Mapped[str] = mapped_column(String(120), nullable=False)
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    dst_port: Mapped[int] = mapped_column(Integer, default=0)
    protocol: Mapped[str] = mapped_column(String(16), default="TCP")
    domain: Mapped[str] = mapped_column(String(240), default="")
    process_name: Mapped[str] = mapped_column(String(120), default="")
    visibility_scope: Mapped[str] = mapped_column(String(48), default="local_host_telemetry")
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class CollectorHealthRecord(Base):
    __tablename__ = "collector_health"

    collector_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    configured: Mapped[bool] = mapped_column(Boolean, default=True)
    authenticated: Mapped[bool] = mapped_column(Boolean, default=True)
    running: Mapped[bool] = mapped_column(Boolean, default=False)
    health_state: Mapped[str] = mapped_column(String(48), default="stopped")
    permission_status: Mapped[str] = mapped_column(String(48), default="ok")
    last_heartbeat: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str] = mapped_column(Text, default="")
    events_collected_total: Mapped[int] = mapped_column(Integer, default=0)
    capabilities_json: Mapped[str] = mapped_column(Text, default="[]")
