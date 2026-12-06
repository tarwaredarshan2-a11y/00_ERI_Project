"""Normalized Mini-SOC Pydantic v2 schemas for events, investigations, tasks, proposals, and responses."""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class InvestigationStatus(str, Enum):
    NEW = "NEW"
    TRIAGING = "TRIAGING"
    INVESTIGATING = "INVESTIGATING"
    AWAITING_DATA = "AWAITING_DATA"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    CONTAINMENT_IN_PROGRESS = "CONTAINMENT_IN_PROGRESS"
    VERIFYING = "VERIFYING"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"
    REOPENED = "REOPENED"


class AnalysisStatus(str, Enum):
    COMPLETED = "completed"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"
    UNKNOWN = "UNKNOWN"
    FAILED = "failed"
    TIMEOUT = "timeout"


class SecurityIndicator(BaseModel):
    indicator_type: str  # domain | ip | file_hash | file | url | user | device | process | email
    value: str
    source_agent: str | None = None
    confidence: float = 0.7
    observed: bool = True


class SecurityEvent(BaseModel):
    event_id: str
    investigation_id: str | None = None
    organisation_id: str = "ORG-001"
    event_type: str  # email | file | network | endpoint_log | auth | threat_intel
    source_id: str = "SRC-MANUAL"
    source_type: str = "manual_submission"
    data_origin: str = "MANUAL"
    timestamp: datetime = Field(default_factory=utc_now)
    is_synthetic: bool = False
    payload: dict[str, Any] = Field(default_factory=dict)
    indicators: list[SecurityIndicator] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentTaskProposal(BaseModel):
    proposal_id: str
    investigation_id: str
    from_agent: str
    target_agent: str
    indicator_type: str
    indicator_value: str
    reason: str
    priority: str = "medium"  # low | medium | high | critical
    depth: int = 1
    payload: dict[str, Any] = Field(default_factory=dict)
    validation_status: str = "pending"  # pending | approved | rejected_duplicate | rejected_cycle | rejected_limit | rejected_permission | rejected_capability
    validation_reason: str = ""
    created_at: datetime = Field(default_factory=utc_now)


class AgentTask(BaseModel):
    task_id: str
    investigation_id: str
    proposal_id: str | None = None
    from_agent: str = "coordinator"
    agent_name: str
    task_type: str
    indicator_type: str = ""
    indicator_value: str = ""
    priority: str = "medium"
    depth: int = 0
    status: str = "pending"  # pending | running | completed | failed | timeout | deduplicated
    payload: dict[str, Any] = Field(default_factory=dict)
    result_finding_id: str | None = None
    error_message: str | None = None
    attempts: int = 0
    duration_ms: int = 0
    created_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime | None = None


class AgentMessage(BaseModel):
    message_id: str
    investigation_id: str
    from_agent: str
    to_agent: str
    message_type: str  # task_proposal | task_dispatch | task_result | context_query | validation_decision
    task_id: str | None = None
    content: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=utc_now)


class EvidenceLink(BaseModel):
    link_id: str
    investigation_id: str | None = None
    incident_id: str | None = None
    source_node: str
    target_node: str
    relationship_type: str
    link_kind: str = "observed"  # observed | inferred
    confidence: float = 0.85
    reason: str = ""
    source_finding_id: str | None = None


class ResponseAction(BaseModel):
    action_id: str
    investigation_id: str | None = None
    incident_id: str
    action_type: str  # quarantine_email | isolate_endpoint | block_domain_ip | disable_account | escalate_incident | collect_evidence
    title: str
    target: str
    priority: str = "medium"
    risk_impact: str = "medium"  # low | medium | high | critical
    reason: str
    expected_impact: str
    rollback_guidance: str = ""
    approval_required: bool = True
    required_role: str = "admin"
    approval_status: str = "pending_approval"  # pending_approval | approved | rejected
    approved_by: str | None = None
    approved_at: datetime | None = None
    dry_run: bool = True
    execution_status: str = "not_executed"  # not_executed | dry_run_completed | executed | failed
    execution_result: str = ""
    verification_status: str = "unverified"  # unverified | verified_contained | verification_failed
    verification_details: str = ""
    created_at: datetime = Field(default_factory=utc_now)


class AuditEvent(BaseModel):
    audit_id: str
    organisation_id: str = "ORG-001"
    investigation_id: str | None = None
    incident_id: str | None = None
    actor: str
    event_type: str
    details: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=utc_now)


class InvestigationOut(BaseModel):
    investigation_id: str
    organisation_id: str
    incident_id: str | None = None
    title: str
    status: str
    analysis_verdict: str = "completed"  # completed | INSUFFICIENT_DATA | UNKNOWN
    initial_event_type: str
    orchestration_id: str | None = None
    summary: str = ""
    missing_telemetry: list[str] = Field(default_factory=list)
    conflicting_findings: list[dict[str, Any]] = Field(default_factory=list)
    completion_checks: dict[str, Any] = Field(default_factory=dict)
    guardrails: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime
