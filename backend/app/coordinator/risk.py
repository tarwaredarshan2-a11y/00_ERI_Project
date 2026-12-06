"""Transparent Risk Assessment Engine — separates Severity, Confidence, Business Impact, and Risk Score."""
from __future__ import annotations

import json
from typing import Any

from app.models.db_models import EvidenceRecord

SEVERITY_WEIGHTS: dict[str, float] = {
    "informational": 10.0,
    "low": 25.0,
    "medium": 50.0,
    "high": 75.0,
    "critical": 95.0,
}

CONFIDENCE_SCORES: dict[str, float] = {
    "low": 35.0,
    "medium": 65.0,
    "high": 90.0,
}

ASSET_CRITICALITY_BONUS: dict[str, float] = {
    "low": 0.0,
    "medium": 2.0,
    "high": 5.0,
    "critical": 8.0,
}


def _deduplicate_evidence(evidence: list[EvidenceRecord]) -> tuple[list[EvidenceRecord], int]:
    """Prevent duplicate evidence records from inflating risk or confidence."""
    unique: list[EvidenceRecord] = []
    seen_hashes: set[str] = set()
    seen_sigs: set[tuple[str, str, str]] = set()
    dups = 0
    for e in evidence:
        if e.hash_ref:
            if e.hash_ref in seen_hashes:
                dups += 1
                continue
            seen_hashes.add(e.hash_ref)
        entities = json.loads(e.entities_json or "{}")
        primary = next((str(v).lower() for v in entities.values() if isinstance(v, str) and v.strip()), "")
        sig = (e.agent_name, e.finding_type, primary)
        if primary and not e.hash_ref:
            if sig in seen_sigs:
                dups += 1
                continue
            seen_sigs.add(sig)
        unique.append(e)
    return unique, dups


def calculate_incident_risk(
    evidence: list[EvidenceRecord],
    explicit_confidence: float | None = None,
    asset_criticality: str = "medium",
) -> dict[str, Any]:
    """Compute an explainable risk score distinguishing severity, confidence, business impact, and risk."""
    unique_ev, dup_count = _deduplicate_evidence(evidence)
    impact_bonus = ASSET_CRITICALITY_BONUS.get(asset_criticality.lower(), 2.0)

    if not unique_ev:
        sev_weight = 25.0
        conf = explicit_confidence if explicit_confidence is not None else 50.0
        multi_bonus = 0.0
        exploit_bonus = 0.0
        agents_count = 0
    else:
        max_sev = max(
            (e.severity.lower() for e in unique_ev),
            key=lambda s: SEVERITY_WEIGHTS.get(s, 0.0),
        )
        sev_weight = SEVERITY_WEIGHTS.get(max_sev, 50.0)
        agents_count = len({e.agent_name for e in unique_ev})
        if explicit_confidence is not None:
            conf = float(explicit_confidence)
        else:
            avg_ev_conf = sum(CONFIDENCE_SCORES.get(e.confidence.lower(), 60.0) for e in unique_ev) / len(unique_ev)
            conf = round(min(98.0, avg_ev_conf + max(0, agents_count - 1) * 5.0), 1)
        multi_bonus = round(max(0, agents_count - 1) * 4.5, 1)

        has_execution_or_exploit = any(
            e.finding_type in ("suspicious_endpoint_sequence", "suspicious_file_structure", "network_c2_anomaly")
            and e.severity.lower() in ("high", "critical")
            for e in unique_ev
        )
        exploit_bonus = 4.0 if has_execution_or_exploit else 0.0

    confidence_factor = round(0.55 + 0.45 * (max(0.0, min(100.0, conf)) / 100.0), 3)
    raw_score = sev_weight * confidence_factor + multi_bonus + exploit_bonus + (impact_bonus if unique_ev else 0.0)
    risk_score = round(min(100.0, raw_score), 1)

    if risk_score >= 85.0:
        risk_level = "critical"
    elif risk_score >= 65.0:
        risk_level = "high"
    elif risk_score >= 40.0:
        risk_level = "medium"
    else:
        risk_level = "low"

    contributing = [
        {"finding_id": e.finding_id, "agent": e.agent_name, "severity": e.severity, "confidence": e.confidence}
        for e in unique_ev
    ]

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_breakdown": {
            "severity_weight": sev_weight,
            "confidence_pct": round(conf, 1),
            "confidence_factor": confidence_factor,
            "business_impact": asset_criticality.lower(),
            "asset_criticality_bonus": impact_bonus if unique_ev else 0.0,
            "exploit_evidence_bonus": exploit_bonus,
            "distinct_agents": agents_count,
            "multi_agent_bonus": multi_bonus,
            "unique_evidence_count": len(unique_ev),
            "duplicates_suppressed": dup_count,
            "contributing_evidence": contributing,
            "formula": "min(100, severity_weight * (0.55 + 0.45 * (confidence / 100)) + (distinct_agents - 1) * 4.5 + exploit_bonus + impact_bonus)",
            "explanation": (
                f"Severity weight ({sev_weight}) scaled by confidence ({confidence_factor}) across "
                f"{len(unique_ev)} unique finding(s) ({dup_count} duplicate(s) suppressed), {agents_count} agent(s) "
                f"(+{multi_bonus}), exploit/execution bonus (+{exploit_bonus}), and {asset_criticality} asset impact."
            ),
        },
    }
