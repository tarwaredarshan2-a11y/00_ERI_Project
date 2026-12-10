from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.db_models import (
    AuditEventRecord,
    EvidenceConflictRecord,
    EvidenceGapRecord,
    EvidenceHypothesisRecord,
    EvidenceRecord,
    EvidenceRelationshipValidationRecord,
)


def _is_elevated(ev: EvidenceRecord) -> bool:
    return (ev.severity or "").lower() in {"medium", "high", "critical"}


def _is_benign(ev: EvidenceRecord) -> bool:
    return (ev.severity or "").lower() in {"info", "informational", "low"}


def _record_hypothesis_audit(
    db: Session,
    organisation_id: str,
    investigation_id: str,
    hypothesis_id: str,
    title: str,
    prev_status: str | None,
    new_status: str,
    prev_score: float | None,
    new_score: float,
    now: datetime,
) -> None:
    if prev_status == new_status and prev_score is not None and abs(prev_score - new_score) < 0.01:
        return
    db.add(
        AuditEventRecord(
            audit_id=f"AUD-{uuid.uuid4().hex[:8].upper()}",
            organisation_id=organisation_id,
            investigation_id=investigation_id,
            actor="system:hypothesis_engine",
            event_type="hypothesis_updated",
            details=f"{hypothesis_id} ({title}): {prev_status}->{new_status} score={new_score:.2f}",
            metadata_json=json.dumps(
                {
                    "hypothesis_id": hypothesis_id,
                    "title": title,
                    "previous_status": prev_status,
                    "new_status": new_status,
                    "previous_score": prev_score,
                    "new_score": new_score,
                }
            ),
            timestamp=now,
        )
    )


def generate_and_rank_hypotheses(
    db: Session,
    investigation_id: str,
    organisation_id: str,
) -> list[dict[str, Any]]:
    """Maintain stable competing investigation hypotheses and log revision history."""
    evidence_rows = (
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
    gap_rows = (
        db.query(EvidenceGapRecord)
        .filter(
            EvidenceGapRecord.investigation_id == investigation_id,
            EvidenceGapRecord.organisation_id == organisation_id,
        )
        .all()
    )
    conflict_rows = (
        db.query(EvidenceConflictRecord)
        .filter(
            EvidenceConflictRecord.investigation_id == investigation_id,
            EvidenceConflictRecord.organisation_id == organisation_id,
        )
        .all()
    )

    existing_by_title = {
        h.title: h
        for h in db.query(EvidenceHypothesisRecord)
        .filter(
            EvidenceHypothesisRecord.investigation_id == investigation_id,
            EvidenceHypothesisRecord.organisation_id == organisation_id,
        )
        .all()
    }

    by_agent: dict[str, list[EvidenceRecord]] = {}
    for ev in evidence_rows:
        by_agent.setdefault(ev.agent_name, []).append(ev)

    validated_rels = [r for r in rel_rows if r.validation_status == "VALIDATED"]
    strong_causal_rels = [
        r for r in validated_rels if r.relationship_type in {"EXECUTED_BY", "CONNECTED_TO", "HASH_MATCH"}
    ]
    open_gaps = [g for g in gap_rows if g.resolution_status == "open"]

    email_high = [e.evidence_id for e in by_agent.get("email_security", []) if _is_elevated(e)]
    file_high = [e.evidence_id for e in by_agent.get("file_security", []) if _is_elevated(e)]
    net_high = [e.evidence_id for e in by_agent.get("network_security", []) if _is_elevated(e)]
    log_high = [e.evidence_id for e in by_agent.get("log_analysis", []) if _is_elevated(e)]
    benign_ids = [e.evidence_id for e in evidence_rows if _is_benign(e)]
    conflict_ids = [c.source_finding_id for c in conflict_rows if c.source_finding_id]

    candidates = []

    h1_support = email_high + file_high + log_high
    h1_score = round(
        min(
            0.96,
            (0.20 if email_high else 0.0)
            + (0.20 if file_high else 0.0)
            + (0.25 if log_high else 0.0)
            + (0.20 if strong_causal_rels else 0.0)
            + (0.10 if validated_rels else 0.0),
        ),
        2,
    )
    h1_missing = [g.required_evidence for g in open_gaps if g.responsible_agent in {"file_security", "log_analysis"}]
    h1_status = "leading" if (h1_support and (strong_causal_rels or len(h1_support) >= 2)) else (
        "unsupported" if not h1_support else "candidate"
    )
    if conflict_ids and h1_support and any(c in h1_support for c in conflict_ids):
        h1_status = "contradicted"
    candidates.append(
        {
            "title": "H1: Multi-stage phishing/payload execution",
            "description": "Initial phishing or suspicious file delivery followed by payload inspection or host execution.",
            "supporting_evidence_ids": h1_support,
            "contradicting_evidence_ids": conflict_ids if h1_status == "contradicted" else [],
            "missing_evidence": h1_missing,
            "status": h1_status,
            "rank_score": h1_score,
            "explanation": (
                f"Heuristic rank {h1_score:.2f} from {len(h1_support)} elevated evidence items and "
                f"{len(strong_causal_rels)} validated causal/identity links."
            ),
        }
    )

    h2_support = net_high + log_high
    h2_connected = [r for r in validated_rels if r.relationship_type == "CONNECTED_TO"]
    h2_score = round(
        min(0.95, (0.40 if net_high else 0.0) + (0.25 if log_high else 0.0) + (0.20 if h2_connected else 0.0)),
        2,
    )
    h2_missing = [g.required_evidence for g in open_gaps if g.responsible_agent in {"network_security", "log_analysis"}]
    candidates.append(
        {
            "title": "H2: Suspicious outbound network or C2 activity",
            "description": "Host established suspicious external network communication or beaconing independently or post-compromise.",
            "supporting_evidence_ids": h2_support,
            "contradicting_evidence_ids": [],
            "missing_evidence": h2_missing,
            "status": "candidate" if h2_support else "unsupported",
            "rank_score": h2_score,
            "explanation": f"Heuristic rank {h2_score:.2f} from {len(net_high)} network and {len(log_high)} endpoint signals.",
        }
    )

    all_high = email_high + file_high + net_high + log_high
    h3_score = round(
        max(0.05, 0.78 - 0.18 * len(all_high) - 0.15 * len(strong_causal_rels)),
        2,
    )
    candidates.append(
        {
            "title": "H3: Benign or expected administrative activity",
            "description": "Observed artifacts are benign or routine operations rather than a coordinated attack.",
            "supporting_evidence_ids": benign_ids,
            "contradicting_evidence_ids": all_high,
            "missing_evidence": [g.required_evidence for g in open_gaps],
            "status": "leading" if not all_high and not open_gaps else ("rejected" if len(all_high) >= 2 else "candidate"),
            "rank_score": h3_score,
            "explanation": f"Heuristic rank {h3_score:.2f} with {len(benign_ids)} low-risk items and {len(all_high)} elevated findings.",
        }
    )

    adequate_evidence = any(
        (e.analysis_status or "").lower() == "completed"
        and bool((e.source_id or "").strip() and (e.method or "").strip())
        for e in evidence_rows
    )
    inadequate_telemetry = (not adequate_evidence) or (bool(open_gaps) and not strong_causal_rels and not all_high)

    h4_score = round(
        min(
            0.95,
            (0.85 if not adequate_evidence else 0.25)
            + 0.15 * len(open_gaps)
            + (0.10 if not all_high and open_gaps else 0.0),
        ),
        2,
    )
    h4_status = (
        "insufficient_evidence"
        if not adequate_evidence
        else ("undetermined" if (open_gaps and not strong_causal_rels) else ("candidate" if open_gaps else "rejected"))
    )
    candidates.append(
        {
            "title": "H4: Incomplete telemetry / unresolved activity",
            "description": "Required telemetry is offline, delayed, or missing; outcome remains UNKNOWN until collected.",
            "supporting_evidence_ids": [],
            "contradicting_evidence_ids": [],
            "missing_evidence": [g.required_evidence for g in open_gaps],
            "status": h4_status,
            "rank_score": h4_score,
            "explanation": f"{len(open_gaps)} required evidence gap(s) remain open; missing sources cannot be treated as benign.",
        }
    )

    candidates.sort(key=lambda item: item["rank_score"], reverse=True)
    if inadequate_telemetry:
        for cand in candidates:
            if cand["title"].startswith(("H1:", "H2:", "H3:")) and cand["status"] == "leading":
                cand["status"] = "insufficient_evidence"
    elif candidates and candidates[0]["status"] not in {"rejected", "contradicted", "unsupported", "undetermined", "insufficient_evidence"}:
        candidates[0]["status"] = "leading"

    now = datetime.now(timezone.utc)
    output: list[dict[str, Any]] = []

    for c in candidates:
        existing = existing_by_title.get(c["title"])
        if existing:
            hyp_id = existing.hypothesis_id
            _record_hypothesis_audit(
                db=db,
                organisation_id=organisation_id,
                investigation_id=investigation_id,
                hypothesis_id=hyp_id,
                title=c["title"],
                prev_status=existing.status,
                new_status=c["status"],
                prev_score=existing.rank_score,
                new_score=c["rank_score"],
                now=now,
            )
            existing.description = c["description"]
            existing.supporting_evidence_json = json.dumps(c["supporting_evidence_ids"])
            existing.contradicting_evidence_json = json.dumps(c["contradicting_evidence_ids"])
            existing.missing_evidence_json = json.dumps(c["missing_evidence"])
            existing.status = c["status"]
            existing.rank_score = c["rank_score"]
            existing.explanation = c["explanation"]
            existing.updated_at = now
        else:
            hyp_id = f"HYP-{uuid.uuid4().hex[:8].upper()}"
            db.add(
                EvidenceHypothesisRecord(
                    hypothesis_id=hyp_id,
                    organisation_id=organisation_id,
                    investigation_id=investigation_id,
                    title=c["title"],
                    description=c["description"],
                    supporting_evidence_json=json.dumps(c["supporting_evidence_ids"]),
                    contradicting_evidence_json=json.dumps(c["contradicting_evidence_ids"]),
                    missing_evidence_json=json.dumps(c["missing_evidence"]),
                    status=c["status"],
                    rank_score=c["rank_score"],
                    explanation=c["explanation"],
                    created_at=now,
                    updated_at=now,
                )
            )
            _record_hypothesis_audit(
                db=db,
                organisation_id=organisation_id,
                investigation_id=investigation_id,
                hypothesis_id=hyp_id,
                title=c["title"],
                prev_status=None,
                new_status=c["status"],
                prev_score=None,
                new_score=c["rank_score"],
                now=now,
            )

        output.append(
            {
                "hypothesis_id": hyp_id,
                "title": c["title"],
                "description": c["description"],
                "supporting_evidence_ids": c["supporting_evidence_ids"],
                "contradicting_evidence_ids": c["contradicting_evidence_ids"],
                "missing_evidence": c["missing_evidence"],
                "status": c["status"],
                "rank_score": c["rank_score"],
                "score_type": "deterministic_heuristic_ranking",
                "explanation": c["explanation"],
            }
        )

    db.commit()
    return output
