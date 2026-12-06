"""TaskDispatcher — executes validated agent tasks with timeout, retry, and failure tracking."""
from __future__ import annotations

import concurrent.futures
import time
from dataclasses import dataclass
from typing import Any

from app.agents.base import AgentContext, AgentExecutionResult, BaseAgent
from app.agents.registry import AgentRegistry, DEFAULT_AGENT_REGISTRY
from app.schemas.soc import AgentTask


@dataclass
class DispatchOutcome:
    status: str  # completed | failed | timeout
    result: AgentExecutionResult | None = None
    error_message: str | None = None
    attempts: int = 0
    duration_ms: int = 0


class TaskDispatcher:
    """Executes specialist agent tasks under strict timeout and retry guards."""

    def __init__(
        self,
        registry: AgentRegistry = DEFAULT_AGENT_REGISTRY,
        default_timeout_seconds: float = 5.0,
        max_retries: int = 1,
    ) -> None:
        self.registry = registry
        self.default_timeout_seconds = default_timeout_seconds
        self.max_retries = max_retries

    def dispatch(
        self,
        task: AgentTask,
        payload: dict[str, Any],
        context: AgentContext,
        timeout_seconds: float | None = None,
    ) -> DispatchOutcome:
        agent: BaseAgent | None = self.registry.get(task.agent_name)
        if not agent:
            return DispatchOutcome(
                status="failed",
                error_message=f"Agent '{task.agent_name}' not found in registry.",
                attempts=1,
            )

        effective_timeout = timeout_seconds or min(
            self.default_timeout_seconds, agent.capability.max_timeout_seconds
        )
        started = time.monotonic()
        last_err = ""
        attempts = 0

        for attempt in range(1, self.max_retries + 2):
            attempts = attempt
            executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
            future = executor.submit(agent.execute, payload, context)
            try:
                res = future.result(timeout=effective_timeout)
                executor.shutdown(wait=False, cancel_futures=True)
                if not isinstance(res, AgentExecutionResult):
                    return DispatchOutcome(
                        status="failed",
                        error_message=f"Invalid response from agent '{task.agent_name}': expected AgentExecutionResult, got {type(res).__name__}.",
                        attempts=attempts,
                        duration_ms=int((time.monotonic() - started) * 1000),
                    )
                return DispatchOutcome(
                    status="completed",
                    result=res,
                    attempts=attempts,
                    duration_ms=int((time.monotonic() - started) * 1000),
                )
            except concurrent.futures.TimeoutError:
                future.cancel()
                executor.shutdown(wait=False, cancel_futures=True)
                last_err = f"Agent '{task.agent_name}' timed out after {effective_timeout}s."
                if attempt > self.max_retries:
                    return DispatchOutcome(
                        status="timeout",
                        error_message=last_err,
                        attempts=attempts,
                        duration_ms=int((time.monotonic() - started) * 1000),
                    )
            except Exception as exc:
                executor.shutdown(wait=False, cancel_futures=True)
                last_err = f"{type(exc).__name__}: {exc}"
                if attempt > self.max_retries:
                    return DispatchOutcome(
                        status="failed",
                        error_message=last_err,
                        attempts=attempts,
                        duration_ms=int((time.monotonic() - started) * 1000),
                    )

        return DispatchOutcome(
            status="failed",
            error_message=last_err or "Unknown execution failure",
            attempts=attempts,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
