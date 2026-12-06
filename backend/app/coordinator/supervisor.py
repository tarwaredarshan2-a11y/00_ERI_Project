"""InvestigationSupervisor — Dynamic Multi-Agent Orchestration Engine.

Interaction loop:
AGENT PROPOSES -> ORCHESTRATOR VALIDATES -> TASK DISPATCHER EXECUTES -> SHARED STATE UPDATES -> COMPLETION ENGINE EVALUATES
"""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.agents.registry import (
    AgentCapabilityRegistry,
    AgentRegistry,
    DEFAULT_AGENT_REGISTRY,
    DEFAULT_CAPABILITY_REGISTRY,
)
from app.coordinator.completion_engine import CompletionEngine
from app.coordinator.correlation import persist_finding_and_correlate
from app.coordinator.state_manager import InvestigationStateManager
from app.coordinator.task_dispatcher import TaskDispatcher
from app.coordinator.task_planner import TaskPlanner
from app.coordinator.task_queue import TaskQueue
from app.coordinator.task_validator import TaskValidator
from app.models.db_models import AgentCommLog, AgentTaskRecord, IncidentRecord
from app.schemas.soc import AgentMessage, InvestigationStatus, SecurityEvent


class InvestigationSupervisor:
    """Coordinates dynamic multi-agent investigations with strict execution safeguards."""

    def __init__(
        self,
        db: Session,
        registry: AgentRegistry = DEFAULT_AGENT_REGISTRY,
        capability_registry: AgentCapabilityRegistry = DEFAULT_CAPABILITY_REGISTRY,
        max_duration_seconds: float = 8.0,
        max_tasks: int = 12,
        max_depth: int = 3,
        max_retries: int = 1,
        agent_timeout_seconds: float = 5.0,
    ) -> None:
        self.db = db
        self.registry = registry
        self.capability_registry = capability_registry
        self.max_duration_seconds = max_duration_seconds
        self.max_tasks = max_tasks
        self.max_depth = max_depth
        self.state = InvestigationStateManager(db)
        self.planner = TaskPlanner(registry)
        self.validator = TaskValidator(capability_registry, max_tasks=max_tasks, max_depth=max_depth)
        self.dispatcher = TaskDispatcher(
            registry, default_timeout_seconds=agent_timeout_seconds, max_retries=max_retries
        )
        self.completion = CompletionEngine()

    def _log_comm(
        self,
        orch_id: str,
        organisation_id: str,
        step_order: int,
        from_agent: str,
        to_agent: str,
        indicator_type: str,
        indicator_value: str,
        status: str,
        reason: str,
        duration_ms: int = 0,
    ) -> dict[str, Any]:
        row = AgentCommLog(
            id=f"COMM-{uuid.uuid4().hex[:8].upper()}",
            orchestration_id=orch_id,
            organisation_id=organisation_id,
            step_order=step_order,
            from_agent=from_agent,
            to_agent=to_agent,
            indicator_type=indicator_type,
            indicator_value=indicator_value[:240],
            status=status,
            reason=reason,
            duration_ms=duration_ms,
        )
        self.db.add(row)
        return {
            "id": row.id,
            "orchestration_id": orch_id,
            "step_order": step_order,
            "from_agent": from_agent,
            "to_agent": to_agent,
            "indicator_type": indicator_type,
            "indicator_value": indicator_value[:240],
            "status": status,
            "reason": reason,
            "duration_ms": duration_ms,
        }

    def run_investigation(self, event: SecurityEvent, title: str | None = None) -> dict[str, Any]:
        started = time.monotonic()
        existing_inv = (
            self.state.get_investigation(event.investigation_id)
            if event.investigation_id
            else None
        )
        if existing_inv:
            inv = existing_inv
            orch_id = inv.orchestration_id or f"ORCH-{uuid.uuid4().hex[:6].upper()}"
            self.state.record_security_event(event, inv.investigation_id)
            self.state.add_indicators(inv.investigation_id, [i.model_dump() for i in event.indicators])
            self.state.record_audit(
                organisation_id=event.organisation_id,
                investigation_id=inv.investigation_id,
                incident_id=inv.incident_id,
                actor="InvestigationSupervisor",
                event_type="late_event_reassessment",
                details=f"Late-arriving {event.event_type} event ({event.event_id}) attached for reassessment.",
            )
            latest_incident_id: str | None = inv.incident_id
        else:
            orch_id = f"ORCH-{uuid.uuid4().hex[:6].upper()}"
            inv = self.state.create_investigation(
                organisation_id=event.organisation_id,
                title=title or f"{event.event_type.title()} investigation ({event.source_id})",
                event=event,
                orchestration_id=orch_id,
            )
            latest_incident_id = None

        self.state.update_status(inv.investigation_id, InvestigationStatus.TRIAGING.value)

        queue = TaskQueue()
        initial_task, initial_payload = self.planner.plan_initial_task(inv.investigation_id, event)
        self.validator.register_initial_task(
            initial_task.agent_name, initial_task.indicator_type, initial_task.indicator_value
        )
        self.state.save_task(initial_task, event.organisation_id)
        queue.enqueue(initial_task, initial_payload)

        comm_trace: list[dict[str, Any]] = []
        proposals_log: list[dict[str, Any]] = []
        tasks_log: list[dict[str, Any]] = []
        all_findings: list[dict[str, Any]] = []
        step = 1

        self.state.update_status(inv.investigation_id, InvestigationStatus.INVESTIGATING.value)

        while not queue.is_empty():
            if time.monotonic() - started > self.max_duration_seconds:
                remaining = queue.pop()
                while remaining:
                    rem_task, _ = remaining
                    t_row = (
                        self.db.query(AgentTaskRecord)
                        .filter(AgentTaskRecord.task_id == rem_task.task_id)
                        .first()
                    )
                    if t_row:
                        t_row.status = "timeout"
                        t_row.error_message = f"Investigation timeout ({self.max_duration_seconds}s) reached."
                        t_row.completed_at = datetime.now(timezone.utc)
                    comm_trace.append(
                        self._log_comm(
                            orch_id,
                            event.organisation_id,
                            step,
                            "supervisor",
                            rem_task.agent_name,
                            rem_task.indicator_type,
                            rem_task.indicator_value,
                            "skipped_timeout",
                            f"Investigation timeout ({self.max_duration_seconds}s) reached; halted remaining tasks.",
                        )
                    )
                    step += 1
                    remaining = queue.pop()
                break

            popped = queue.pop()
            if not popped:
                break
            task, runtime_payload = popped

            task_row = (
                self.db.query(AgentTaskRecord)
                .filter(AgentTaskRecord.task_id == task.task_id)
                .first()
            )
            if task_row:
                task_row.status = "running"

            self.state.record_message(
                AgentMessage(
                    message_id=f"MSG-{uuid.uuid4().hex[:8].upper()}",
                    investigation_id=inv.investigation_id,
                    from_agent="supervisor",
                    to_agent=task.agent_name,
                    message_type="task_dispatch",
                    task_id=task.task_id,
                    content={"indicator_type": task.indicator_type, "indicator_value": task.indicator_value, "depth": task.depth},
                ),
                event.organisation_id,
            )

            cap = self.capability_registry.get_capability(task.agent_name)
            ctx = self.state.build_agent_context(
                inv.investigation_id,
                event.organisation_id,
                task.task_id,
                task.depth,
                allowed_indicator_types=cap.supported_indicator_types if cap else None,
            )
            outcome = self.dispatcher.dispatch(task, runtime_payload, ctx)

            if outcome.status != "completed" or outcome.result is None:
                if task_row:
                    task_row.status = outcome.status
                    task_row.error_message = outcome.error_message
                    task_row.attempts = outcome.attempts
                    task_row.duration_ms = outcome.duration_ms
                    task_row.completed_at = datetime.now(timezone.utc)
                self.state.record_audit(
                    organisation_id=event.organisation_id,
                    investigation_id=inv.investigation_id,
                    actor=task.agent_name,
                    event_type="task_failed",
                    details=outcome.error_message or "Task failed",
                )
                comm_trace.append(
                    self._log_comm(
                        orch_id,
                        event.organisation_id,
                        step,
                        "supervisor",
                        task.agent_name,
                        task.indicator_type,
                        task.indicator_value,
                        outcome.status,
                        outcome.error_message or "Task failed",
                        outcome.duration_ms,
                    )
                )
                tasks_log.append(
                    {
                        "task_id": task.task_id,
                        "agent_name": task.agent_name,
                        "status": outcome.status,
                        "error_message": outcome.error_message,
                        "duration_ms": outcome.duration_ms,
                    }
                )
                step += 1
                continue

            exec_res = outcome.result
            finding = exec_res.finding
            finding.data_origin = event.data_origin
            if latest_incident_id and not finding.incident_id:
                finding.incident_id = latest_incident_id

            ev_row = persist_finding_and_correlate(self.db, finding)
            latest_incident_id = ev_row.incident_id or latest_incident_id
            if latest_incident_id and not inv.incident_id:
                inv.incident_id = latest_incident_id
                inc = self.db.query(IncidentRecord).filter(IncidentRecord.incident_id == latest_incident_id).first()
                if inc and not inc.investigation_id:
                    inc.investigation_id = inv.investigation_id

            if task_row:
                task_row.status = "completed"
                task_row.result_finding_id = finding.finding_id
                task_row.attempts = outcome.attempts
                task_row.duration_ms = outcome.duration_ms
                task_row.completed_at = datetime.now(timezone.utc)

            all_findings.append(finding.model_dump())
            self.state.add_indicators(
                inv.investigation_id, [i.model_dump() for i in exec_res.extracted_indicators]
            )
            self.state.add_missing_telemetry(inv.investigation_id, exec_res.missing_telemetry)

            comm_trace.append(
                self._log_comm(
                    orch_id,
                    event.organisation_id,
                    step,
                    task.from_agent,
                    task.agent_name,
                    task.indicator_type,
                    task.indicator_value,
                    "completed",
                    f"{task.agent_name} produced {finding.finding_id} (severity={finding.severity}).",
                    outcome.duration_ms,
                )
            )
            tasks_log.append(
                {
                    "task_id": task.task_id,
                    "agent_name": task.agent_name,
                    "status": "completed",
                    "finding_id": finding.finding_id,
                    "duration_ms": outcome.duration_ms,
                }
            )
            step += 1

            # Process proposals emitted by the specialist agent
            for prop in exec_res.proposals:
                val = self.validator.validate(prop)
                prop.validation_status = val.status
                prop.validation_reason = val.reason
                self.state.save_proposal(prop, event.organisation_id)
                self.state.record_message(
                    AgentMessage(
                        message_id=f"MSG-{uuid.uuid4().hex[:8].upper()}",
                        investigation_id=inv.investigation_id,
                        from_agent=prop.from_agent,
                        to_agent="supervisor",
                        message_type="task_proposal",
                        content={
                            "proposal_id": prop.proposal_id,
                            "target_agent": prop.target_agent,
                            "indicator_type": prop.indicator_type,
                            "indicator_value": prop.indicator_value,
                            "validation_status": val.status,
                            "reason": val.reason,
                        },
                    ),
                    event.organisation_id,
                )
                proposals_log.append(
                    {
                        "proposal_id": prop.proposal_id,
                        "from_agent": prop.from_agent,
                        "target_agent": prop.target_agent,
                        "indicator_type": prop.indicator_type,
                        "indicator_value": prop.indicator_value,
                        "validation_status": val.status,
                        "validation_reason": val.reason,
                    }
                )
                if val.approved:
                    new_task, new_payload = self.planner.plan_from_proposal(prop)
                    self.state.save_task(new_task, event.organisation_id)
                    queue.enqueue(new_task, new_payload)
                else:
                    comm_trace.append(
                        self._log_comm(
                            orch_id,
                            event.organisation_id,
                            step,
                            prop.from_agent,
                            prop.target_agent,
                            prop.indicator_type,
                            prop.indicator_value,
                            val.status,
                            val.reason,
                        )
                    )
                    step += 1

        self.db.flush()
        comp = self.completion.evaluate(self.db, inv.investigation_id)
        inv.guardrails_json = json.dumps(
            {
                "max_tasks": self.max_tasks,
                "max_depth": self.max_depth,
                "timeout_seconds": self.max_duration_seconds,
                "tasks_executed": len(tasks_log),
            }
        )
        inv.summary = (
            f"Completed {len(tasks_log)} task(s) across {len(comp['checks']['agents_covered'])} agent(s); "
            f"status={comp['status']}, verdict={comp['verdict']}."
        )
        self.db.commit()

        primary = all_findings[0] if all_findings else {}
        followups = all_findings[1:] if len(all_findings) > 1 else []
        return {
            "investigation_id": inv.investigation_id,
            "orchestration_id": orch_id,
            "primary_finding": primary,
            "incident_id": inv.incident_id or latest_incident_id,
            "followup_findings": followups,
            "comm_trace": comm_trace,
            "tasks": tasks_log,
            "proposals": proposals_log,
            "completion": comp,
            "guardrails": {
                "max_followup_indicators": self.validator.max_followup_per_type,
                "timeout_seconds": self.max_duration_seconds,
                "max_depth": self.max_depth,
                "risk_gate_triggered": len(followups) > 0,
            },
        }
