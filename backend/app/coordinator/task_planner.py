"""TaskPlanner — creates initial and follow-up AgentTask objects from SecurityEvents and Proposals."""
from __future__ import annotations

import uuid
from typing import Any

from app.agents.registry import AgentRegistry, DEFAULT_AGENT_REGISTRY
from app.schemas.soc import AgentTask, AgentTaskProposal, SecurityEvent


class TaskPlanner:
    """Translates initial SecurityEvents and validated AgentTaskProposals into AgentTasks."""

    def __init__(self, registry: AgentRegistry = DEFAULT_AGENT_REGISTRY) -> None:
        self.registry = registry

    def plan_initial_task(self, investigation_id: str, event: SecurityEvent) -> tuple[AgentTask, dict[str, Any]]:
        agent = self.registry.find_by_event_type(event.event_type)
        agent_name = agent.capability.agent_name if agent else "email_security"
        primary_ind = event.indicators[0] if event.indicators else None
        ind_type = primary_ind.indicator_type if primary_ind else event.event_type
        ind_val = primary_ind.value if primary_ind else event.event_id

        task = AgentTask(
            task_id=f"TASK-{uuid.uuid4().hex[:8].upper()}",
            investigation_id=investigation_id,
            agent_name=agent_name,
            task_type=f"initial_{event.event_type}_triage",
            indicator_type=ind_type,
            indicator_value=ind_val[:240],
            priority="high",
            depth=0,
            status="pending",
            payload=event.payload,
        )
        return task, dict(event.payload)

    def plan_from_proposal(self, proposal: AgentTaskProposal) -> tuple[AgentTask, dict[str, Any]]:
        task = AgentTask(
            task_id=f"TASK-{uuid.uuid4().hex[:8].upper()}",
            investigation_id=proposal.investigation_id,
            proposal_id=proposal.proposal_id,
            from_agent=proposal.from_agent,
            agent_name=proposal.target_agent,
            task_type=f"followup_{proposal.indicator_type}",
            indicator_type=proposal.indicator_type,
            indicator_value=proposal.indicator_value[:240],
            priority=proposal.priority,
            depth=proposal.depth,
            status="pending",
            payload=proposal.payload,
        )
        return task, dict(proposal.payload)
