"""Common Specialist Agent Contract, Capabilities, and Execution Context."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field

from app.schemas.finding import FindingSchema
from app.schemas.soc import AgentTaskProposal, SecurityIndicator


class AgentCapability(BaseModel):
    agent_name: str
    display_name: str
    supported_event_types: list[str]
    supported_indicator_types: list[str]
    allowed_tools: list[str] = Field(default_factory=list)
    allowed_delegation_targets: list[str] = Field(default_factory=list)
    max_timeout_seconds: float = 5.0
    description: str = ""


@dataclass
class AgentContext:
    investigation_id: str
    organisation_id: str
    task_id: str
    depth: int = 0
    parent_task_id: str | None = None
    input_evidence_ids: list[str] = field(default_factory=list)
    shared_findings: list[dict[str, Any]] = field(default_factory=list)
    shared_indicators: list[dict[str, Any]] = field(default_factory=list)
    missing_telemetry: list[str] = field(default_factory=list)
    org_network_sessions: list[dict[str, Any]] = field(default_factory=list)
    org_recent_endpoint_events: list[dict[str, Any]] = field(default_factory=list)


class AgentExecutionResult(BaseModel):
    finding: FindingSchema
    proposals: list[AgentTaskProposal] = Field(default_factory=list)
    extracted_indicators: list[SecurityIndicator] = Field(default_factory=list)
    missing_telemetry: list[str] = Field(default_factory=list)
    verification_outcome: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class BaseAgent(ABC):
    """Common interface for all current and future ERI specialist agents."""

    capability: AgentCapability

    @abstractmethod
    def execute(self, payload: dict[str, Any], context: AgentContext) -> AgentExecutionResult:
        """Execute deterministic/hybrid analysis and return normalized finding + follow-up proposals."""
