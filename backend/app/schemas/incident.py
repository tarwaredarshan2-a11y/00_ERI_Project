"""Pydantic schemas for incidents, timelines, and recommended actions."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.schemas.finding import FindingSchema


class RecommendedAction(BaseModel):
    id: str
    title: str
    priority: str
    reason: str
    expected_outcome: str
    approval_required: bool = True
    execution_status: str = "pending_approval"


class AuditEntry(BaseModel):
    timestamp: datetime
    actor: str
    action: str
    details: str


class TimelineEvent(BaseModel):
    event_time: datetime
    title: str
    agent_name: str
    evidence_id: str
    finding_id: str
    subtitle: str
    severity: str


class CorrelationExplanation(BaseModel):
    source_finding: str
    target_finding: str
    source_agent: str
    target_agent: str
    shared_entity_type: str
    shared_entity_value: str
    link_kind: str
    reason: str


class IncidentSummaryOut(BaseModel):
    incident_id: str
    organisation_id: str
    title: str
    category: str
    severity: str
    confidence: float | None = None
    confidence_method: str
    risk_score: float | None = None
    risk_level: str = "medium"
    risk_breakdown: dict[str, Any] = Field(default_factory=dict)
    status: str
    affected_entity: str
    assigned_analyst: str | None = None
    related_agents: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class IncidentDetailOut(IncidentSummaryOut):
    summary_what: str
    summary_why: str
    summary_assets: str
    summary_confirmed: str
    summary_uncertain: str
    timeline: list[TimelineEvent] = Field(default_factory=list)
    evidence: list[FindingSchema] = Field(default_factory=list)
    correlation_explanations: list[CorrelationExplanation] = Field(default_factory=list)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)
    audit_history: list[AuditEntry] = Field(default_factory=list)
    entities: dict[str, list[Any]] = Field(default_factory=dict)


class IncidentUpdateRequest(BaseModel):
    status: str | None = None
    assigned_analyst: str | None = None
    action_id: str | None = None
    action_status: str | None = None
