"""Module 4: Alternative Attack Hypothesis Generator.

Maintains multiple competing deterministic hypotheses per investigation,
associates supporting/contradicting/missing evidence, and ranks them
without letting an LLM invent evidence or confirm attacks independently.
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
    EvidenceHypothesisRecord,
    EvidenceRecord,
    EvidenceRelationshipValidationRecord,
)


def generate_and_rank_hypotheses(
    db: Session,
    investigation_id: str,
    organisation_id: str,
) -> list[dict[str, Any]]:
    """Generate, score, and persist competing investigation hypotheses."""
    ev_rows = (
        db.query(EvidenceRecord)
        .filter(
            EvidenceRecord.investigation_id == investigation_id,
            EvidenceRecord.organisation_id == organisation_id,
        )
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
    conflicts = (
        db.query(EvidenceConflictRecord)
        .filter(
            EvidenceConflictRecord.investigation_id == investigation_id,
            EvidenceConflictRecord.organisation_id == organisation_id,
        )
        .all()
    )
    gaps = (
        db.query(EvidenceGapRecord)
        .filter(
            EvidenceGapRecord.investigation_id == investigation_id,
            EvidenceGapRecord.organisation_id == organisation_id,
        )
        .all()
    )

    db.query(EvidenceHypothesisRecord).filter(
        EvidenceHypothesisRecord.investigation_id == investigation_id,
        EvidenceHypothesisRecord.organisation_id == organisation_id,
    ).delete()

    malicious_ev = [e for e in ev_rows if e.severity in ("medium", "high", "critical")]
    benign_ev = [e for e in ev_rows if e.severity in ("informational", "low")]
    validated_rels = [r for r in rel_rows if r.validation_status == "VALIDATED"]
    unresolved_gaps = [g for g in gaps if g.resolution_status in ("unresolved", "unavailable")]
    conflict_ids = [c.source_finding_id for c in conflicts]

    email_mal = [e.finding_id for e in malicious_ev if e.agent_name == "email_security"]
    file_mal = [e.finding_id for e in malicious_ev if e.agent_name == "file_security"]
    net_mal = [e.finding_id for e in malicious_ev if e.agent_name == "network_security"]
    log_mal = [e.finding_id for e in malicious_ev if e.agent_name == "log_analysis"]

    candidates = [
        {
            "title": "H1: Multi-Stage Phishing / Payload Execution",
            "description": "Suspicious email or file delivery led to endpoint execution and/or external callback.",
            "supporting": email_mal + file_mal + log_mal,
            "contradicting": [e.finding_id for e in benign_ev if e.agent_name in ("file_security", "log_analysis")] + conflict_ids,
            "missing": [g.required_evidence for g in unresolved_gaps if g.responsible_agent in ("file_security", "log_analysis")],
            "base": 0.25 + 0.20 * len(email_mal) + 0.20 * len(file_mal) + 0.25 * len(log_mal) + 0.10 * len(validated_rels),
        },
        {
            "title": "H2: Command-and-Control (C2) / Suspicious Network Activity",
            "description": "Host initiated suspicious external DNS, port, or periodic beaconing connections.",
            "supporting": net_mal + log_mal,
            "contradicting": [e.finding_id for e in benign_ev if e.agent_name == "network_security"] + conflict_ids,
            "missing": [g.required_evidence for g in unresolved_gaps if g.responsible_agent in ("network_security", "log_analysis")],
            "base": 0.20 + 0.30 * len(net_mal) + 0.20 * len(log_mal),
        },
        {
            "title": "H3: Benign Administrative / Routine Software Activity",
            "description": "Observed alerts reflect legitimate user operations, software updates, or false positives.",
            "supporting": [e.finding_id for e in benign_ev],
            "contradicting": [e.finding_id for e in malicious_ev],
            "missing": [],
            "base": 0.70 if (benign_ev and not malicious_ev) else (0.25 if len(malicious_ev) <= 1 else 0.08),
        },
        {
            "title": "H4: Incomplete Telemetry / Unresolved Activity",
            "description": "Available telemetry is insufficient or contradicted; additional collection is required.",
            "supporting": [g.gap_id for g in unresolved_gaps] + [c.conflict_id for c in conflicts],
            "contradicting": [e.finding_id for e in malicious_ev] if not unresolved_gaps and not conflicts else [],
            "missing": [g.required_evidence for g in unresolved_gaps],
            "base": 0.20 + 0.18 * len(unresolved_gaps) + 0.22 * len(conflicts),
        },
    ]

    out: list[dict[str, Any]] = []
    for item in candidates:
        supp = list(dict.fromkeys(item["supporting"]))
        contr = list(dict.fromkeys(item["contradicting"]))
        miss = list(dict.fromkeys(item["missing"]))
        raw_score = max(0.05, min(0.98, item["base"] - 0.12 * len(contr)))

        if contr and len(contr) >= len(supp) and len(supp) > 0:
            status = "weakened"
        elif not supp and contr:
            status = "rejected"
        elif len(supp) >= 2 and not contr and not miss:
            status = "supported"
        elif miss and supp:
            status = "active"
        elif supp:
            status = "supported"
        else:
            status = "weakened"

        hid = f"HYP-{uuid.uuid4().hex[:8].upper()}"
        explanation = (
            f"Supported by {len(supp)} observation(s), weakened by {len(contr)} contradicting item(s), "
            f"with {len(miss)} missing telemetry requirement(s)."
        )
        db.add(
            EvidenceHypothesisRecord(
                hypothesis_id=hid,
                organisation_id=organisation_id,
                investigation_id=investigation_id,
                title=item["title"],
                description=item["description"],
                supporting_evidence_json=json.dumps(supp),
                contradicting_evidence_json=json.dumps(contr),
                missing_evidence_json=json.dumps(miss),
                status=status,
                rank_score=round(raw_score, 3),
                explanation=explanation,
                updated_at=datetime.now(timezone.utc),
            )
        )
        out.append(
            {
                "hypothesis_id": hid,
                "investigation_id": investigation_id,
                "title": item["title"],
                "description": item["description"],
                "supporting_evidence_ids": supp,
                "contradicting_evidence_ids": contr,
                "missing_evidence": miss,
                "status": status,
                "rank_score": round(raw_score, 3),
                "explanation": explanation,
            }
        )

    out.sort(key=lambda h: h["rank_score"], reverse=True)
    db.commit()
    return out
