"""Module 1: Typed Evidence Relationship Validator.

Validates cross-agent relationships using actual entity identifiers, hashes,
process lineage, provenance, and timestamps. Temporal proximity alone never
establishes causation (marked WEAK or REJECTED).
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.db_models import (
    EvidenceLinkRecord,
    EvidenceRecord,
    EvidenceRelationshipValidationRecord,
)

RELATIONSHIP_TYPES = {
    "ATTACHED_TO",
    "HASH_MATCH",
    "EXECUTED_BY",
    "PARENT_OF",
    "CONNECTED_TO",
    "OBSERVED_ON",
    "TEMPORALLY_ASSOCIATED",
    "POSSIBLY_ASSOCIATED_WITH",
    "CONTRADICTED_BY",
}


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def validate_investigation_relationships(
    db: Session,
    investigation_id: str,
    organisation_id: str,
) -> list[dict[str, Any]]:
    """Validate and persist typed relationships between evidence records in an investigation."""
    ev_rows = (
        db.query(EvidenceRecord)
        .filter(
            EvidenceRecord.investigation_id == investigation_id,
            EvidenceRecord.organisation_id == organisation_id,
        )
        .order_by(EvidenceRecord.event_time.asc())
        .all()
    )

    # Clear prior validations for this investigation before recomputing deterministically
    db.query(EvidenceRelationshipValidationRecord).filter(
        EvidenceRelationshipValidationRecord.investigation_id == investigation_id,
        EvidenceRelationshipValidationRecord.organisation_id == organisation_id,
    ).delete()

    validations: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str, str]] = set()

    def _add_val(
        src_ev: EvidenceRecord,
        dst_ev: EvidenceRecord,
        rel_type: str,
        status: str,
        conf: float,
        attrs: dict[str, Any],
        reason: str,
    ) -> None:
        key = (src_ev.evidence_id, dst_ev.evidence_id, rel_type)
        if key in seen_pairs:
            return
        seen_pairs.add(key)
        vid = f"RELV-{uuid.uuid4().hex[:8].upper()}"
        row = EvidenceRelationshipValidationRecord(
            validation_id=vid,
            organisation_id=organisation_id,
            investigation_id=investigation_id,
            source_evidence_id=src_ev.evidence_id,
            target_evidence_id=dst_ev.evidence_id,
            relationship_type=rel_type,
            validation_status=status,
            confidence=round(conf, 3),
            supporting_attributes_json=json.dumps(attrs),
            provenance=f"{src_ev.method} -> {dst_ev.method}",
            reason=reason,
        )
        db.add(row)
        # Reuse EvidenceLinkRecord for validated/weak links if not already present
        if status in ("VALIDATED", "WEAK"):
            existing_link = (
                db.query(EvidenceLinkRecord)
                .filter(
                    EvidenceLinkRecord.investigation_id == investigation_id,
                    EvidenceLinkRecord.organisation_id == organisation_id,
                    EvidenceLinkRecord.source_node == src_ev.finding_id,
                    EvidenceLinkRecord.target_node == dst_ev.finding_id,
                    EvidenceLinkRecord.relationship_type == rel_type,
                )
                .first()
            )
            if not existing_link:
                db.add(
                    EvidenceLinkRecord(
                        link_id=f"LINK-{uuid.uuid4().hex[:8].upper()}",
                        organisation_id=organisation_id,
                        investigation_id=investigation_id,
                        incident_id=src_ev.incident_id or dst_ev.incident_id,
                        source_node=src_ev.finding_id,
                        target_node=dst_ev.finding_id,
                        relationship_type=rel_type,
                        link_kind="observed" if status == "VALIDATED" else "inferred",
                        confidence=round(conf, 3),
                        reason=reason,
                        source_finding_id=src_ev.finding_id,
                    )
                )

        validations.append(
            {
                "validation_id": vid,
                "source_evidence_id": src_ev.evidence_id,
                "target_evidence_id": dst_ev.evidence_id,
                "source_finding_id": src_ev.finding_id,
                "target_finding_id": dst_ev.finding_id,
                "source_agent": src_ev.agent_name,
                "target_agent": dst_ev.agent_name,
                "relationship_type": rel_type,
                "validation_status": status,
                "confidence": round(conf, 3),
                "supporting_attributes": attrs,
                "provenance": f"{src_ev.method} -> {dst_ev.method}",
                "reason": reason,
            }
        )

    for idx, left in enumerate(ev_rows):
        l_ent = json.loads(left.entities_json or "{}")
        l_time = _to_utc(left.event_time)
        l_hash = (left.hash_ref or l_ent.get("file_hash") or "").strip().lower()
        l_file = str(l_ent.get("file") or "").strip().lower()
        l_domain = str(l_ent.get("domain") or "").strip().lower()
        l_ip = str(l_ent.get("ip") or "").strip().lower()
        l_user = str(l_ent.get("user") or "").strip().lower()
        l_dev = str(l_ent.get("device") or "").strip().lower()

        for right in ev_rows[idx + 1 :]:
            r_ent = json.loads(right.entities_json or "{}")
            r_time = _to_utc(right.event_time)
            r_hash = (right.hash_ref or r_ent.get("file_hash") or "").strip().lower()
            r_file = str(r_ent.get("file") or "").strip().lower()
            r_domain = str(r_ent.get("domain") or "").strip().lower()
            r_ip = str(r_ent.get("ip") or "").strip().lower()
            r_user = str(r_ent.get("user") or "").strip().lower()
            r_dev = str(r_ent.get("device") or "").strip().lower()

            delta_sec = abs((r_time - l_time).total_seconds()) if (l_time and r_time) else None

            # 1. HASH_MATCH or CONTRADICTED_BY (same filename, different hash)
            if l_hash and r_hash and l_hash == r_hash:
                _add_val(
                    left,
                    right,
                    "HASH_MATCH",
                    "VALIDATED",
                    0.95,
                    {"sha256": l_hash},
                    f"Exact SHA-256 match ({l_hash[:12]}...) across {left.agent_name} and {right.agent_name}.",
                )
            elif l_file and r_file and l_file == r_file and l_hash and r_hash and l_hash != r_hash:
                _add_val(
                    left,
                    right,
                    "CONTRADICTED_BY",
                    "REJECTED",
                    0.90,
                    {"file": l_file, "hash_a": l_hash[:12], "hash_b": r_hash[:12]},
                    f"Filename '{l_file}' has conflicting SHA-256 hashes ({l_hash[:8]} vs {r_hash[:8]}).",
                )

            # 2. ATTACHED_TO (Email -> File attachment reference)
            l_atts = [str(a).lower() for a in (l_ent.get("attachments") or [])]
            if left.agent_name == "email_security" and right.agent_name == "file_security":
                if (r_file and r_file in l_atts) or (l_user and r_user and l_user == r_user):
                    _add_val(
                        right,
                        left,
                        "ATTACHED_TO",
                        "VALIDATED" if (r_file and r_file in l_atts) else "WEAK",
                        0.92 if (r_file and r_file in l_atts) else 0.60,
                        {"attachment": r_file or None, "user": l_user or None},
                        "File finding directly matched to email attachment metadata."
                        if (r_file and r_file in l_atts)
                        else "Email and file share recipient user but lack explicit attachment filename match.",
                    )

            # 3. CONNECTED_TO (Shared domain or IP)
            if l_domain and r_domain and l_domain == r_domain:
                has_prov = bool(left.source_id and right.source_id)
                _add_val(
                    left,
                    right,
                    "CONNECTED_TO",
                    "VALIDATED" if has_prov else "WEAK",
                    0.88 if has_prov else 0.55,
                    {"domain": l_domain},
                    f"Shared external domain '{l_domain}' observed with valid provenance.",
                )
            if l_ip and r_ip and l_ip == r_ip:
                _add_val(
                    left,
                    right,
                    "CONNECTED_TO",
                    "VALIDATED",
                    0.86,
                    {"ip": l_ip},
                    f"Shared IP address '{l_ip}' observed across {left.agent_name} and {right.agent_name}.",
                )

            # 4. OBSERVED_ON / EXECUTED_BY / PARENT_OF (Host/Device & Process attribution)
            if l_dev and r_dev and l_dev == r_dev:
                _add_val(
                    left,
                    right,
                    "OBSERVED_ON",
                    "VALIDATED",
                    0.85,
                    {"device": l_dev},
                    f"Both observations attributed to device '{l_dev}'.",
                )
            elif l_user and r_user and l_user == r_user:
                _add_val(
                    left,
                    right,
                    "OBSERVED_ON",
                    "VALIDATED",
                    0.80,
                    {"user": l_user},
                    f"Both observations attributed to user '{l_user}'.",
                )

            if right.agent_name == "log_analysis" and ("->" in (right.summary or "") or "process" in (right.raw_excerpt or "").lower()):
                if (l_dev and r_dev and l_dev == r_dev) or (l_user and r_user and l_user == r_user):
                    _add_val(
                        left,
                        right,
                        "EXECUTED_BY",
                        "VALIDATED" if (l_dev and r_dev and l_dev == r_dev) else "WEAK",
                        0.82 if (l_dev and r_dev and l_dev == r_dev) else 0.55,
                        {"device": r_dev or None, "user": r_user or None},
                        "Endpoint process lineage linked via matching device/user identity.",
                    )

            # 5. Temporal-only check: NEVER establish causation from time alone
            has_entity_link = any(
                [
                    l_hash and r_hash and l_hash == r_hash,
                    l_domain and r_domain and l_domain == r_domain,
                    l_ip and r_ip and l_ip == r_ip,
                    l_dev and r_dev and l_dev == r_dev,
                    l_user and r_user and l_user == r_user,
                ]
            )
            if not has_entity_link and delta_sec is not None and delta_sec <= 3600:
                _add_val(
                    left,
                    right,
                    "TEMPORALLY_ASSOCIATED",
                    "WEAK",
                    0.30,
                    {"delta_seconds": round(delta_sec, 1)},
                    "Events occurred within 1 hour, but share no validated entity identifier; causation rejected.",
                )

    db.commit()
    return validations
