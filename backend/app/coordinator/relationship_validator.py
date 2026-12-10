"""Module 1: Typed Evidence Relationship Validator (Semantically Hardened).

Validates cross-agent relationships using actual entity identifiers, hashes,
process lineage, provenance, and timestamps.
- Email/file domain mentions emit MENTIONED_DOMAIN (WEAK), never CONNECTED_TO.
- User-only matches emit ASSOCIATED_WITH_USER (WEAK), never device OBSERVED_ON.
- Execution attribution requires matching device AND (file hash, filename, or PID/path).
- Temporal proximity alone never establishes causation (WEAK).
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
    "MENTIONED_DOMAIN",
    "ASSOCIATED_WITH_USER",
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
        db.add(
            EvidenceRelationshipValidationRecord(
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
        )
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
        l_pid = str(l_ent.get("process_id") or l_ent.get("pid") or "").strip()

        for right in ev_rows[idx + 1 :]:
            r_ent = json.loads(right.entities_json or "{}")
            r_time = _to_utc(right.event_time)
            r_hash = (right.hash_ref or r_ent.get("file_hash") or "").strip().lower()
            r_file = str(r_ent.get("file") or "").strip().lower()
            r_domain = str(r_ent.get("domain") or "").strip().lower()
            r_ip = str(r_ent.get("ip") or "").strip().lower()
            r_user = str(r_ent.get("user") or "").strip().lower()
            r_dev = str(r_ent.get("device") or "").strip().lower()
            r_pid = str(r_ent.get("process_id") or r_ent.get("pid") or "").strip()
            r_exe = str(r_ent.get("executable_path") or r_ent.get("process") or "").strip().lower()

            delta_sec = abs((r_time - l_time).total_seconds()) if (l_time and r_time) else None

            l_has_prov = bool((left.source_id or "").strip() and (left.method or "").strip())
            r_has_prov = bool((right.source_id or "").strip() and (right.method or "").strip())
            both_have_prov = l_has_prov and r_has_prov

            # 1. HASH_MATCH (identity only) or CONTRADICTED_BY (same filename, different hash)
            if l_hash and r_hash and l_hash == r_hash:
                _add_val(
                    left,
                    right,
                    "HASH_MATCH",
                    "VALIDATED" if both_have_prov else "WEAK",
                    0.95 if both_have_prov else 0.45,
                    {"sha256": l_hash, "provenance_complete": both_have_prov},
                    (
                        f"Exact SHA-256 identity match ({l_hash[:12]}...) across {left.agent_name} and {right.agent_name}."
                        if both_have_prov
                        else f"SHA-256 match ({l_hash[:12]}...) downgraded to WEAK due to incomplete source_id/method provenance."
                    ),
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

            # 2. ATTACHED_TO (only VALIDATED when email attachment metadata explicitly lists the file + provenance)
            l_atts = [str(a).lower() for a in (l_ent.get("attachments") or [])]
            if left.agent_name == "email_security" and right.agent_name == "file_security":
                if r_file and r_file in l_atts:
                    _add_val(
                        right,
                        left,
                        "ATTACHED_TO",
                        "VALIDATED" if both_have_prov else "WEAK",
                        0.92 if both_have_prov else 0.45,
                        {"attachment": r_file, "provenance_complete": both_have_prov},
                        (
                            f"File '{r_file}' directly matched email attachment metadata."
                            if both_have_prov
                            else f"File '{r_file}' matched email attachment metadata, but downgraded to WEAK due to missing provenance."
                        ),
                    )
                elif l_user and r_user and l_user == r_user:
                    _add_val(
                        right,
                        left,
                        "POSSIBLY_ASSOCIATED_WITH",
                        "WEAK",
                        0.45,
                        {"user": l_user},
                        "Email and file share recipient user but lack explicit attachment filename or hash match.",
                    )

            # 3. CONNECTED_TO vs MENTIONED_DOMAIN
            if l_domain and r_domain and l_domain == r_domain:
                has_network_obs = "network_security" in (left.agent_name, right.agent_name)
                if has_network_obs and both_have_prov:
                    _add_val(
                        left,
                        right,
                        "CONNECTED_TO",
                        "VALIDATED",
                        0.88,
                        {"domain": l_domain, "provenance_complete": True},
                        f"Network telemetry observed connection/DNS to '{l_domain}' matching indicator in {left.agent_name}/{right.agent_name}.",
                    )
                else:
                    _add_val(
                        left,
                        right,
                        "MENTIONED_DOMAIN",
                        "WEAK",
                        0.50 if has_network_obs else 0.40,
                        {"domain": l_domain, "provenance_complete": both_have_prov},
                        f"Both {left.agent_name} and {right.agent_name} mention '{l_domain}', without complete network connection telemetry + provenance.",
                    )

            # 4. Shared IP context (requires network observation + provenance for CONNECTED_TO)
            if l_ip and r_ip and l_ip == r_ip:
                has_network_obs = "network_security" in (left.agent_name, right.agent_name)
                if has_network_obs and both_have_prov:
                    _add_val(
                        left,
                        right,
                        "CONNECTED_TO",
                        "VALIDATED",
                        0.86,
                        {"ip": l_ip, "provenance_complete": True},
                        f"Network observation linked to IP '{l_ip}' with valid provenance.",
                    )
                else:
                    _add_val(
                        left,
                        right,
                        "POSSIBLY_ASSOCIATED_WITH",
                        "WEAK",
                        0.50,
                        {"ip": l_ip, "provenance_complete": both_have_prov},
                        f"Shared IP '{l_ip}' without complete network flow attribution and provenance.",
                    )

            # 5. Device OBSERVED_ON vs User ASSOCIATED_WITH_USER
            if l_dev and r_dev:
                if l_dev == r_dev:
                    _add_val(
                        left,
                        right,
                        "OBSERVED_ON",
                        "VALIDATED" if both_have_prov else "WEAK",
                        0.85 if both_have_prov else 0.45,
                        {"device": l_dev, "provenance_complete": both_have_prov},
                        (
                            f"Both observations explicitly attributed to device '{l_dev}'."
                            if both_have_prov
                            else f"Device '{l_dev}' matched, but downgraded to WEAK due to incomplete provenance."
                        ),
                    )
                elif l_user and r_user and l_user == r_user:
                    _add_val(
                        left,
                        right,
                        "ASSOCIATED_WITH_USER",
                        "WEAK",
                        0.40,
                        {"user": l_user, "device_a": l_dev, "device_b": r_dev},
                        f"Same user '{l_user}' observed on different devices ('{l_dev}' vs '{r_dev}'); same-device attribution rejected.",
                    )
            elif l_user and r_user and l_user == r_user:
                _add_val(
                    left,
                    right,
                    "ASSOCIATED_WITH_USER",
                    "WEAK",
                    0.55,
                    {"user": l_user},
                    f"Shared user identity '{l_user}', but device attribution is incomplete.",
                )

            # 6. EXECUTED_BY requires matching device + (hash match, file/exe match, or PID) + provenance
            if right.agent_name == "log_analysis" and (
                "->" in (right.summary or "") or "process" in (right.raw_excerpt or "").lower()
            ):
                same_device = bool(l_dev and r_dev and l_dev == r_dev)
                has_file_or_pid_attr = bool(
                    (l_hash and r_hash and l_hash == r_hash)
                    or (l_file and (l_file in (right.raw_excerpt or "").lower() or l_file in r_exe))
                    or (l_pid and r_pid and l_pid == r_pid)
                )
                if same_device and has_file_or_pid_attr and both_have_prov:
                    _add_val(
                        left,
                        right,
                        "EXECUTED_BY",
                        "VALIDATED",
                        0.88,
                        {"device": r_dev, "file": l_file or None, "pid": r_pid or None, "provenance_complete": True},
                        "Endpoint execution attributed via matching device, file hash/name/PID, and complete provenance.",
                    )
                elif (l_user and r_user and l_user == r_user) or same_device:
                    _add_val(
                        left,
                        right,
                        "POSSIBLY_ASSOCIATED_WITH",
                        "WEAK",
                        0.45,
                        {"device": r_dev or None, "user": r_user or None, "provenance_complete": both_have_prov},
                        "Process activity occurred on user/device, but lacks file hash/path/PID or complete provenance proving execution.",
                    )

            # 7. Temporal-only check: NEVER establish causation from time alone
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
