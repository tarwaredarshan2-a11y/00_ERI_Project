"""InvestigationSupervisor — Dynamic Multi-Agent Orchestration Engine.

Interaction loop:
AGENT PROPOSES -> ORCHESTRATOR VALIDATES -> TASK DISPATCHER EXECUTES -> SHARED STATE UPDATES -> COMPLETION ENGINE EVALUATES
"""
from __future__ import annotations

import concurrent.futures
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
from app.coordinator.confidence_engine import evaluate_evidence_reliability_and_conflicts
from app.coordinator.correlation import (
    detect_duplicate_and_conflicting_evidence,
    persist_finding_and_correlate,
)
from app.coordinator.gap_detector import detect_evidence_gaps
from app.coordinator.hypothesis_engine import generate_and_rank_hypotheses
from app.coordinator.relationship_validator import validate_investigation_relationships
from app.coordinator.state_manager import InvestigationStateManager
from app.coordinator.task_dispatcher import TaskDispatcher
from app.coordinator.task_planner import TaskPlanner
from app.coordinator.task_queue import TaskQueue
from app.coordinator.task_validator import TaskValidator
from app.models.db_models import AgentCommLog, AgentTaskRecord, EvidenceRecord, IncidentRecord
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
        verification_outcomes: list[dict[str, Any]] = []
        parallel_waves = 0
        max_wave_size = 1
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

            wave = queue.pop_wave(max_batch=4)
            if not wave:
                break
            if len(wave) > 1:
                parallel_waves += 1
                max_wave_size = max(max_wave_size, len(wave))

            prepared: list[tuple[Any, dict[str, Any], Any, Any]] = []
            for task, runtime_payload in wave:
                task_row = (
                    self.db.query(AgentTaskRecord)
                    .filter(AgentTaskRecord.task_id == task.task_id)
                    .first()
                )
                if task_row:
                    task_row.status = "running"

                cap = self.capability_registry.get_capability(task.agent_name)
                ctx = self.state.build_agent_context(
                    inv.investigation_id,
                    event.organisation_id,
                    task.task_id,
                    task.depth,
                    allowed_indicator_types=cap.supported_indicator_types if cap else None,
                    parent_task_id=task.proposal_id,
                )
                self.state.record_message(
                    AgentMessage(
                        message_id=f"MSG-{uuid.uuid4().hex[:8].upper()}",
                        investigation_id=inv.investigation_id,
                        from_agent=task.from_agent or "supervisor",
                        to_agent=task.agent_name,
                        message_type="task_dispatch",
                        task_id=task.task_id,
                        content={
                            "indicator_type": task.indicator_type,
                            "indicator_value": task.indicator_value,
                            "depth": task.depth,
                            "parent_task_id": ctx.parent_task_id,
                            "input_evidence_ids": ctx.input_evidence_ids,
                            "parallel_wave_size": len(wave),
                        },
                    ),
                    event.organisation_id,
                )
                prepared.append((task, runtime_payload, ctx, task_row))

            if len(prepared) == 1:
                t0, rp0, ctx0, _ = prepared[0]
                outcomes = [self.dispatcher.dispatch(t0, rp0, ctx0)]
            else:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(prepared))) as wave_pool:
                    futures = [
                        wave_pool.submit(self.dispatcher.dispatch, t, rp, c)
                        for t, rp, c, _ in prepared
                    ]
                    outcomes = [f.result() for f in futures]

            for (task, runtime_payload, ctx, task_row), outcome in zip(prepared, outcomes):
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

                if exec_res.verification_outcome:
                    verification_outcomes.append(
                        {
                            "agent_name": task.agent_name,
                            "finding_id": finding.finding_id,
                            "indicator": task.indicator_value,
                            "outcome": exec_res.verification_outcome,
                        }
                    )

                self.state.record_message(
                    AgentMessage(
                        message_id=f"MSG-{uuid.uuid4().hex[:8].upper()}",
                        investigation_id=inv.investigation_id,
                        from_agent=task.agent_name,
                        to_agent="supervisor",
                        message_type="task_result",
                        task_id=task.task_id,
                        content={
                            "output_evidence_ids": [finding.evidence_id],
                            "finding_id": finding.finding_id,
                            "severity": finding.severity,
                            "verification_outcome": exec_res.verification_outcome,
                        },
                    ),
                    event.organisation_id,
                )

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
                        "verification_outcome": exec_res.verification_outcome,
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
        inv_evidence = (
            self.db.query(EvidenceRecord)
            .filter(EvidenceRecord.investigation_id == inv.investigation_id)
            .all()
        )
        dup_conflict = detect_duplicate_and_conflicting_evidence(inv_evidence)
        conflicts = list(dup_conflict.get("conflicts", []))
        high_risk_upstream = any(e.severity in ("high", "critical") for e in inv_evidence)
        for v_item in verification_outcomes:
            if high_risk_upstream and v_item["outcome"] == "Not observed in collected telemetry":
                conflicts.append(
                    {
                        "type": "telemetry_verification_gap",
                        "agent_name": v_item["agent_name"],
                        "finding_id": v_item["finding_id"],
                        "indicator": v_item["indicator"],
                        "detail": (
                            f"Upstream finding is high/critical, but {v_item['agent_name']} did not observe "
                            f"'{v_item['indicator']}' in collected telemetry."
                        ),
                    }
                )
        inv.conflicting_findings_json = json.dumps(conflicts)
        comp = self.completion.evaluate(self.db, inv.investigation_id)
        inv.guardrails_json = json.dumps(
            {
                "max_tasks": self.max_tasks,
                "max_depth": self.max_depth,
                "timeout_seconds": self.max_duration_seconds,
                "tasks_executed": len(tasks_log),
                "parallel_waves": parallel_waves,
                "max_wave_size": max_wave_size,
                "contradictions_count": len(conflicts),
            }
        )
        inv.summary = (
            f"Completed {len(tasks_log)} task(s) across {len(comp['checks']['agents_covered'])} agent(s); "
            f"status={comp['status']}, verdict={comp['verdict']}."
        )
        self.db.commit()

        # Run ERI-X Evidence & Investigation Intelligence (Modules 1-4)
        rel_vals = validate_investigation_relationships(self.db, inv.investigation_id, event.organisation_id)
        conf_report = evaluate_evidence_reliability_and_conflicts(self.db, inv.investigation_id, event.organisation_id)
        gaps_report = detect_evidence_gaps(self.db, inv.investigation_id, event.organisation_id)
        hyps_report = generate_and_rank_hypotheses(self.db, inv.investigation_id, event.organisation_id)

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
            "verification_outcomes": verification_outcomes,
            "conflicts": conflicts,
            "completion": comp,
            "eri_x": {
                "relationship_validations": len(rel_vals),
                "factual_conflicts": conf_report["conflict_count"],
                "evidence_gaps": len([g for g in gaps_report if g["resolution_status"] != "resolved"]),
                "top_hypothesis": hyps_report[0]["title"] if hyps_report else None,
            },
            "guardrails": {
                "max_followup_indicators": self.validator.max_followup_per_type,
                "timeout_seconds": self.max_duration_seconds,
                "max_depth": self.max_depth,
                "risk_gate_triggered": len(followups) > 0,
                "parallel_waves": parallel_waves,
                "max_wave_size": max_wave_size,
            },
        }
