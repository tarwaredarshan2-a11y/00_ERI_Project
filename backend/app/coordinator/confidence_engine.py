"""Module 2: Evidence Reliability, 5-State Assessment & Contradiction Engine.

- Distinguishes factual contradictions from mere severity disagreements.
- Does NOT mark a finding CONFIRMED merely from a validated hash/identity link;
  requires multi-agent malicious corroboration + complete provenance.
- Separates AgentParticipation (observed_agents / 4) from SourceAvailability
  (available_required_sources / total_required_sources).
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.db_models import (
    EvidenceConflictRecord,
    EvidenceGapRecord,
    EvidenceRecord,
    EvidenceRelationshipValidationRecord,
)

DETECTOR_CONFIDENCE_MAP = {"low": 0.40, "medium": 0.68, "high": 0.90}
ALL_SPECIALIST_AGENTS = {"email_security", "file_security", "network_security", "log_analysis"}


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def evaluate_evidence_reliability_and_conflicts(
    db: Session,
    investigation_id: str,
    organisation_id: str,
) -> dict[str, Any]:
    """Detect factual contradictions and compute multi-level deterministic evidence confidence."""
    ev_rows = (
        db.query(EvidenceRecord)
        .filter(
            EvidenceRecord.investigation_id == investigation_id,
            EvidenceRecord.organisation_id == organisation_id,
        )
        .order_by(EvidenceRecord.event_time.asc())
        .all()
    )
    rel_rows = (
        db.query(EvidenceRelationshipValidationRecord)
        .filter(
            EvidenceRelationshipValidationRecord.investigation_id == investigation_id,
            EvidenceRelationshipValidationRecord.organisation_id == organisation_id,
        )
        .all()
    )
    gap_rows = (
        db.query(EvidenceGapRecord)
        .filter(
            EvidenceGapRecord.investigation_id == investigation_id,
            EvidenceGapRecord.organisation_id == organisation_id,
        )
        .all()
    )

    db.query(EvidenceConflictRecord).filter(
        EvidenceConflictRecord.investigation_id == investigation_id,
        EvidenceConflictRecord.organisation_id == organisation_id,
    ).delete()

    conflicts: list[dict[str, Any]] = []
    contradicted_finding_ids: set[str] = set()
    seen_conflict_keys: set[tuple[str, str, str]] = set()

    def _add_conflict(ctype: str, src: EvidenceRecord, dst: EvidenceRecord, explanation: str) -> None:
        key = (ctype, src.finding_id, dst.finding_id)
        if key in seen_conflict_keys:
            return
        seen_conflict_keys.add(key)
        cid = f"CONF-{uuid.uuid4().hex[:8].upper()}"
        db.add(
            EvidenceConflictRecord(
                conflict_id=cid,
                organisation_id=organisation_id,
                investigation_id=investigation_id,
                conflict_type=ctype,
                source_finding_id=src.finding_id,
                target_finding_id=dst.finding_id,
                explanation=explanation,
                status="open",
            )
        )
        contradicted_finding_ids.add(src.finding_id)
        contradicted_finding_ids.add(dst.finding_id)
        conflicts.append(
            {
                "conflict_id": cid,
                "conflict_type": ctype,
                "source_finding_id": src.finding_id,
                "target_finding_id": dst.finding_id,
                "explanation": explanation,
                "status": "open",
            }
        )

    for ev in ev_rows:
        if not ev.source_id or not ev.method:
            _add_conflict(
                "missing_provenance",
                ev,
                ev,
                f"Finding {ev.finding_id} lacks complete source_id or detection method provenance.",
            )

    # Pairwise factual contradiction & duplicate checks (severity differences are NOT contradictions)
    for idx, left in enumerate(ev_rows):
        l_ent = json.loads(left.entities_json or "{}")
        l_hash = (left.hash_ref or l_ent.get("file_hash") or "").strip().lower()
        l_file = str(l_ent.get("file") or "").strip().lower()
        l_user = str(l_ent.get("user") or "").strip().lower()
        l_dev = str(l_ent.get("device") or "").strip().lower()
        l_time = _to_utc(left.event_time)

        for right in ev_rows[idx + 1 :]:
            r_ent = json.loads(right.entities_json or "{}")
            r_hash = (right.hash_ref or r_ent.get("file_hash") or "").strip().lower()
            r_file = str(r_ent.get("file") or "").strip().lower()
            r_user = str(r_ent.get("user") or "").strip().lower()
            r_dev = str(r_ent.get("device") or "").strip().lower()
            r_time = _to_utc(right.event_time)

            if l_file and r_file and l_file == r_file and l_hash and r_hash and l_hash != r_hash:
                _add_conflict(
                    "hash_mismatch",
                    left,
                    right,
                    f"File '{l_file}' has different SHA-256 hashes in {left.finding_id} ({l_hash[:10]}...) and {right.finding_id} ({r_hash[:10]}...).",
                )

            if l_user and r_user and l_user == r_user and l_dev and r_dev and l_dev != r_dev:
                if l_time and r_time and abs((r_time - l_time).total_seconds()) <= 60:
                    _add_conflict(
                        "incompatible_entity",
                        left,
                        right,
                        f"User '{l_user}' attributed to two different devices ('{l_dev}' vs '{r_dev}') within 60 seconds.",
                    )

            if left.agent_name == "email_security" and right.agent_name == "log_analysis":
                if l_time and r_time and (l_time - r_time).total_seconds() > 600:
                    _add_conflict(
                        "timestamp_inconsistency",
                        left,
                        right,
                        f"Endpoint log {right.finding_id} timestamp precedes email {left.finding_id} by >10 minutes.",
                    )

            if left.agent_name == right.agent_name and l_hash and r_hash and l_hash == r_hash:
                _add_conflict(
                    "duplicate_evidence",
                    left,
                    right,
                    f"Dependent/duplicate evidence in {left.agent_name}: {left.finding_id} and {right.finding_id} share hash {l_hash[:10]}...",
                )

    # Corroborating validated relationships (excluding identity-only HASH_MATCH if single-agent)
    corroborating_rels = [
        r
        for r in rel_rows
        if r.validation_status == "VALIDATED" and r.relationship_type in ("ATTACHED_TO", "CONNECTED_TO", "EXECUTED_BY", "OBSERVED_ON")
    ]
    corroborated_ev_ids = {r.source_evidence_id for r in corroborating_rels} | {
        r.target_evidence_id for r in corroborating_rels
    }
    independent_malicious_agents = {
        e.agent_name
        for e in ev_rows
        if e.severity in ("medium", "high", "critical")
        and (e.analysis_status or "").lower() == "completed"
        and bool((e.source_id or "").strip() and (e.method or "").strip())
    }
    independent_source_ids = {
        (e.source_id or "").strip()
        for e in ev_rows
        if e.severity in ("medium", "high", "critical")
        and (e.analysis_status or "").lower() == "completed"
        and bool((e.source_id or "").strip() and (e.method or "").strip())
    }

    evidence_assessments: list[dict[str, Any]] = []
    reliability_scores: list[float] = []
    detector_scores: list[float] = []

    for ev in ev_rows:
        det_score = DETECTOR_CONFIDENCE_MAP.get(ev.confidence.lower(), 0.55)
        prov_complete = 1.0 if (ev.source_id and ev.method and ev.raw_excerpt) else 0.6
        is_contradicted = ev.finding_id in contradicted_finding_ids
        is_corroborated = ev.evidence_id in corroborated_ev_ids

        if (ev.analysis_status or "").lower() in ("unknown", "insufficient_data", "failed", "timeout"):
            state = "UNKNOWN"
            rel_score = 0.25
        elif is_contradicted:
            state = "CONTRADICTED"
            rel_score = 0.30
        elif (
            is_corroborated
            and len(independent_malicious_agents) >= 2
            and len(independent_source_ids) >= 2
            and ev.severity in ("high", "critical")
            and det_score >= 0.80
            and prov_complete == 1.0
        ):
            state = "CONFIRMED"
            rel_score = min(0.95, 0.5 * det_score + 0.5 * prov_complete)
        elif det_score >= 0.65:
            state = "SUPPORTED"
            rel_score = min(0.85, 0.5 * det_score + 0.5 * prov_complete)
        else:
            state = "UNVERIFIED"
            rel_score = 0.45

        detector_scores.append(det_score)
        reliability_scores.append(rel_score)
        evidence_assessments.append(
            {
                "finding_id": ev.finding_id,
                "evidence_id": ev.evidence_id,
                "agent_name": ev.agent_name,
                "evidence_state": state,
                "detector_confidence": round(det_score, 3),
                "evidence_reliability": round(rel_score, 3),
                "provenance_complete": prov_complete == 1.0,
            }
        )

    observed_agents = {e.agent_name for e in ev_rows if e.agent_name in ALL_SPECIALIST_AGENTS}
    agent_participation = round(len(observed_agents) / len(ALL_SPECIALIST_AGENTS), 3)

    applicable_gaps = [g for g in gap_rows if g.resolution_status != "not_applicable"]
    if applicable_gaps:
        available_count = sum(1 for g in applicable_gaps if g.source_availability == "available")
        source_availability = round(available_count / len(applicable_gaps), 3)
    else:
        source_availability = 1.0 if observed_agents else 0.0

    validated_rels = [r for r in rel_rows if r.validation_status == "VALIDATED"]
    rel_confidence = (
        round(sum(r.confidence for r in validated_rels) / len(validated_rels), 3)
        if validated_rels
        else 0.0
    )

    db.commit()
    return {
        "investigation_id": investigation_id,
        "score_type": "deterministic_heuristic_assessment",
        "confidence_type": "deterministic_heuristic_confidence",
        "is_calibrated_probability": False,
        "independent_corroboration_count": len(independent_malicious_agents),
        "detector_confidence": round(max(detector_scores), 3) if detector_scores else 0.0,
        "evidence_reliability": (
            round(min(reliability_scores), 3)
            if conflicts
            else (round(sum(reliability_scores) / len(reliability_scores), 3) if reliability_scores else 0.0)
        ),
        "relationship_confidence": rel_confidence,
        "agent_participation": agent_participation,
        "source_availability": source_availability,
        "telemetry_coverage": source_availability,
        "conflict_count": len(conflicts),
        "conflicts": conflicts,
        "evidence_assessments": evidence_assessments,
    }
