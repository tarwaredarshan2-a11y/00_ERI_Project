"""TaskValidator — enforces capability, permission, deduplication, cycle, depth, and task-count limits."""
from __future__ import annotations

from dataclasses import dataclass
import re

from app.agents.registry import AgentCapabilityRegistry, DEFAULT_CAPABILITY_REGISTRY
from app.schemas.soc import AgentTaskProposal

BENIGN_INTERNAL_DOMAINS = {"localhost", "127.0.0.1", "acme-sme.local", "eri-sec.local", "example.com"}
DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")


def _is_valid_external_domain(domain: str) -> bool:
    d = domain.strip().lower().rstrip(".")
    if not d or d in BENIGN_INTERNAL_DOMAINS or d.endswith(".local"):
        return False
    return bool(DOMAIN_RE.match(d))


@dataclass
class ValidationResult:
    approved: bool
    status: str  # approved | deduplicated | skipped_invalid | skipped_limit | rejected_cycle | rejected_permission | rejected_capability
    reason: str


class TaskValidator:
    """Validates every AgentTaskProposal before it can be queued or dispatched."""

    def __init__(
        self,
        capability_registry: AgentCapabilityRegistry = DEFAULT_CAPABILITY_REGISTRY,
        max_tasks: int = 12,
        max_depth: int = 3,
        max_followup_per_type: int = 3,
    ) -> None:
        self.capability_registry = capability_registry
        self.max_tasks = max_tasks
        self.max_depth = max_depth
        self.max_followup_per_type = max_followup_per_type
        self._seen_keys: set[tuple[str, str, str]] = set()
        self._delegation_edges: set[tuple[str, str, str]] = set()
        self._type_counts: dict[tuple[str, str], int] = {}
        self._dispatched_count = 0

    def register_initial_task(self, agent_name: str, indicator_type: str, indicator_value: str) -> None:
        self._seen_keys.add((agent_name, indicator_type.lower(), indicator_value.strip().lower()))
        self._dispatched_count += 1

    def validate(self, proposal: AgentTaskProposal) -> ValidationResult:
        cap = self.capability_registry.get_capability(proposal.target_agent)
        if not cap:
            return ValidationResult(
                approved=False,
                status="rejected_capability",
                reason=f"Target agent '{proposal.target_agent}' is not registered.",
            )

        if not self.capability_registry.supports_indicator(proposal.target_agent, proposal.indicator_type):
            return ValidationResult(
                approved=False,
                status="rejected_capability",
                reason=f"Agent '{proposal.target_agent}' does not support indicator type '{proposal.indicator_type}'.",
            )

        if not self.capability_registry.can_delegate(proposal.from_agent, proposal.target_agent):
            return ValidationResult(
                approved=False,
                status="rejected_permission",
                reason=f"Agent '{proposal.from_agent}' is not permitted to delegate to '{proposal.target_agent}'.",
            )

        if proposal.depth > self.max_depth:
            return ValidationResult(
                approved=False,
                status="skipped_limit",
                reason=f"Max delegation depth ({self.max_depth}) exceeded at depth {proposal.depth}.",
            )

        norm_val = proposal.indicator_value.strip().lower()
        dedup_key = (proposal.target_agent, proposal.indicator_type.lower(), norm_val)
        if dedup_key in self._seen_keys:
            return ValidationResult(
                approved=False,
                status="deduplicated",
                reason=f"Duplicate task for {proposal.target_agent} on {proposal.indicator_type}='{proposal.indicator_value}'.",
            )

        if proposal.indicator_type.lower() == "domain" and not _is_valid_external_domain(norm_val):
            self._seen_keys.add(dedup_key)
            return ValidationResult(
                approved=False,
                status="skipped_invalid",
                reason=f"Domain '{proposal.indicator_value}' failed validation or is an internal/benign domain.",
            )

        type_key = (proposal.target_agent, proposal.indicator_type.lower())
        if self._type_counts.get(type_key, 0) >= self.max_followup_per_type:
            return ValidationResult(
                approved=False,
                status="skipped_limit",
                reason=f"Execution limit ({self.max_followup_per_type} indicators) reached for {proposal.target_agent}/{proposal.indicator_type}.",
            )

        if self._dispatched_count >= self.max_tasks:
            return ValidationResult(
                approved=False,
                status="skipped_limit",
                reason=f"Max dispatched tasks ({self.max_tasks}) reached for investigation.",
            )

        # Cycle check: if target_agent already delegated back to from_agent on this indicator
        reverse_edge = (proposal.target_agent, proposal.from_agent, norm_val)
        if reverse_edge in self._delegation_edges:
            return ValidationResult(
                approved=False,
                status="rejected_cycle",
                reason=f"Delegation cycle detected between '{proposal.from_agent}' and '{proposal.target_agent}' on '{proposal.indicator_value}'.",
            )

        self._seen_keys.add(dedup_key)
        self._delegation_edges.add((proposal.from_agent, proposal.target_agent, norm_val))
        self._type_counts[type_key] = self._type_counts.get(type_key, 0) + 1
        self._dispatched_count += 1
        return ValidationResult(
            approved=True,
            status="approved",
            reason=f"Proposal approved for {proposal.target_agent} (depth={proposal.depth}).",
        )
