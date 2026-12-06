"""Bounded TaskQueue for dynamic multi-agent orchestration."""
from __future__ import annotations

from collections import deque
from typing import Any

from app.schemas.soc import AgentTask

PRIORITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class TaskQueue:
    """In-run priority queue keeping in-memory binary payloads alongside persisted AgentTask metadata."""

    def __init__(self) -> None:
        self._items: list[tuple[int, int, AgentTask, dict[str, Any]]] = []
        self._seq = 0

    def enqueue(self, task: AgentTask, runtime_payload: dict[str, Any]) -> None:
        rank = PRIORITY_RANK.get(task.priority.lower(), 2)
        self._seq += 1
        self._items.append((rank, self._seq, task, runtime_payload))
        self._items.sort(key=lambda item: (item[0], item[1]))

    def pop(self) -> tuple[AgentTask, dict[str, Any]] | None:
        if not self._items:
            return None
        _, _, task, runtime_payload = self._items.pop(0)
        return task, runtime_payload

    def pop_wave(self, max_batch: int = 4) -> list[tuple[AgentTask, dict[str, Any]]]:
        """Pop the next ready task plus any other queued tasks at the same depth for parallel execution."""
        first = self.pop()
        if not first:
            return []
        wave = [first]
        target_depth = first[0].depth
        remaining: list[tuple[int, int, AgentTask, dict[str, Any]]] = []
        for item in self._items:
            if len(wave) < max_batch and item[2].depth == target_depth:
                wave.append((item[2], item[3]))
            else:
                remaining.append(item)
        self._items = remaining
        return wave

    def __len__(self) -> int:
        return len(self._items)

    def is_empty(self) -> bool:
        return len(self._items) == 0
