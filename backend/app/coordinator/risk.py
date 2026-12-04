"""Transparent Risk Assessment Engine — separates Severity, Confidence, and Risk Score."""
from __future__ import annotations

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


def calculate_incident_risk(
    evidence: list[EvidenceRecord],
    explicit_confidence: float | None = None,
) -> dict[str, Any]:
    """Compute an explainable risk score distinguishing severity, confidence, and risk.

    Formula:
      risk_score = min(100, severity_weight * (0.55 + 0.45 * (confidence / 100)) + multi_agent_bonus)
    """
    if not evidence:
        sev_weight = 25.0
        conf = explicit_confidence if explicit_confidence is not None else 50.0
        multi_bonus = 0.0
        agents_count = 0
    else:
        max_sev = max(
            (e.severity.lower() for e in evidence),
            key=lambda s: SEVERITY_WEIGHTS.get(s, 0.0),
        )
        sev_weight = SEVERITY_WEIGHTS.get(max_sev, 50.0)
        agents_count = len({e.agent_name for e in evidence})
        if explicit_confidence is not None:
            conf = float(explicit_confidence)
        else:
            avg_ev_conf = sum(CONFIDENCE_SCORES.get(e.confidence.lower(), 60.0) for e in evidence) / len(evidence)
            conf = round(min(98.0, avg_ev_conf + max(0, agents_count - 1) * 5.0), 1)
        multi_bonus = round(max(0, agents_count - 1) * 4.5, 1)

    confidence_factor = round(0.55 + 0.45 * (max(0.0, min(100.0, conf)) / 100.0), 3)
    risk_score = round(min(100.0, sev_weight * confidence_factor + multi_bonus), 1)

    if risk_score >= 85.0:
        risk_level = "critical"
    elif risk_score >= 65.0:
        risk_level = "high"
    elif risk_score >= 40.0:
        risk_level = "medium"
    else:
        risk_level = "low"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_breakdown": {
            "severity_weight": sev_weight,
            "confidence_pct": round(conf, 1),
            "confidence_factor": confidence_factor,
            "distinct_agents": agents_count,
            "multi_agent_bonus": multi_bonus,
            "formula": "min(100, severity_weight * (0.55 + 0.45 * (confidence / 100)) + (distinct_agents - 1) * 4.5)",
            "explanation": (
                f"Severity weight ({sev_weight}) scaled by confidence factor ({confidence_factor}) "
                f"plus multi-agent corroboration bonus ({multi_bonus}) across {agents_count} agent(s)."
            ),
        },
    }
