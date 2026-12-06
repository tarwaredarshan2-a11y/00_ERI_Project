"""Common Finding and Evidence schemas shared across all four specialist agents."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class FindingSchema(BaseModel):
    finding_id: str
    evidence_id: str
    agent_name: str
    organisation_id: str = "ORG-001"
    source_id: str = "SRC-MANUAL"
    data_origin: str = "MANUAL"
    finding_type: str
    severity: str
    confidence: str
    confidence_method: str
    event_time: datetime
    observed_at: datetime
    title: str
    summary: str
    raw_excerpt: str = ""
    entities: dict[str, Any] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)
    method: str
    hash_ref: str | None = None
    incident_id: str | None = None
    investigation_id: str | None = None
    task_id: str | None = None
    analysis_status: str = "completed"
    schema_version: str = "1.0"
