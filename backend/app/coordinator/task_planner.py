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

    def optimize_gap_tasks(
        self,
        investigation_id: str,
        gaps: list[dict[str, Any]],
        hypotheses: list[dict[str, Any]],
        existing_agents: set[str],
        max_recommendations: int = 3,
    ) -> list[dict[str, Any]]:
        """Score and prioritise follow-up tasks from unresolved evidence gaps & active hypotheses."""
        cost_map = {
            "email_security": 0.10,
            "network_security": 0.20,
            "file_security": 0.25,
            "log_analysis": 0.30,
        }
        prio_weight = {"critical": 0.95, "high": 0.80, "medium": 0.55, "low": 0.30}
        recommendations: list[dict[str, Any]] = []

        for g in gaps:
            agent = g["responsible_agent"]
            if g["resolution_status"] == "resolved":
                continue
            if agent in existing_agents:
                recommendations.append(
                    {
                        "agent_name": agent,
                        "action": "skip",
                        "score": 0.0,
                        "reason": f"Skipped duplicate: {agent} task already executed in investigation.",
                    }
                )
                continue
            if g["source_availability"] in ("offline", "permission_denied", "not_connected"):
                recommendations.append(
                    {
                        "agent_name": agent,
                        "action": "blocked",
                        "score": 0.0,
                        "reason": f"Blocked ({g['reason_code']}): {g['explanation']}",
                    }
                )
                continue

            hyp_boost = 0.15 if any(g["required_evidence"] in h.get("missing_evidence", []) for h in hypotheses) else 0.0
            score = round(prio_weight.get(g["priority"], 0.5) + hyp_boost - cost_map.get(agent, 0.2), 3)
            recommendations.append(
                {
                    "agent_name": agent,
                    "action": "recommended",
                    "priority": g["priority"],
                    "score": score,
                    "required_evidence": g["required_evidence"],
                    "reason": f"Selected via heuristic (importance={prio_weight.get(g['priority'], 0.5)}, hypothesis_boost={hyp_boost}, cost={cost_map.get(agent, 0.2)}).",
                }
            )

        recommendations.sort(key=lambda r: r["score"], reverse=True)
        selected_count = 0
        for rec in recommendations:
            if rec["action"] == "recommended":
                selected_count += 1
                if selected_count > max_recommendations:
                    rec["action"] = "deferred"
                    rec["reason"] = f"Deferred by max_recommendations={max_recommendations} safety limit."
        return recommendations
