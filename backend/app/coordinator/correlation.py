"""ERI Coordinator — evidence persistence, entity resolution, cross-agent correlation, and graph builder."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.db_models import AgentStatusRecord, EvidenceLinkRecord, EvidenceRecord, IncidentRecord, InvestigationRecord
from app.schemas.finding import FindingSchema

CORRELATION_KEYS = ("domain", "file_hash", "user", "ip", "device")
SEV_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def detect_duplicate_and_conflicting_evidence(evidence: list[EvidenceRecord]) -> dict[str, Any]:
    """Identify duplicate evidence records and conflicting findings on shared entities."""
    seen_hashes: dict[str, str] = {}
    seen_sigs: dict[tuple[str, str, str], str] = {}
    duplicates: list[dict[str, str]] = []
    entity_observations: dict[tuple[str, str], list[EvidenceRecord]] = {}

    for ev in evidence:
        if ev.hash_ref:
            if ev.hash_ref in seen_hashes:
                duplicates.append(
                    {
                        "finding_id": ev.finding_id,
                        "duplicate_of": seen_hashes[ev.hash_ref],
                        "reason": f"Matching hash_ref {ev.hash_ref[:16]}...",
                    }
                )
            else:
                seen_hashes[ev.hash_ref] = ev.finding_id

        entities = json.loads(ev.entities_json or "{}")
        keys = _extract_key_values(entities)
        primary_val = next(iter(keys.values()), "")
        sig = (ev.agent_name, ev.finding_type, primary_val)
        if primary_val:
            if sig in seen_sigs and not ev.hash_ref:
                duplicates.append(
                    {
                        "finding_id": ev.finding_id,
                        "duplicate_of": seen_sigs[sig],
                        "reason": f"Same agent/type/entity ({ev.agent_name}, {primary_val})",
                    }
                )
            else:
                seen_sigs[sig] = ev.finding_id

        for k, v in keys.items():
            entity_observations.setdefault((k, v), []).append(ev)

    conflicts: list[dict[str, Any]] = []
    for (k, v), rows in entity_observations.items():
        if len(rows) < 2:
            continue
        sevs = {r.severity.lower() for r in rows}
        has_high = bool(sevs & {"high", "critical"})
        has_benign = bool(sevs & {"informational", "low"})
        if has_high and has_benign:
            conflicts.append(
                {
                    "entity_type": k,
                    "entity_value": v,
                    "findings": [
                        {"finding_id": r.finding_id, "agent": r.agent_name, "severity": r.severity}
                        for r in rows
                    ],
                    "reason": f"Conflicting severity assessments on {k}='{v}' across agents; requires analyst review.",
                }
            )

    return {"duplicates": duplicates, "conflicts": conflicts}


def _extract_key_values(entities: dict[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    for k in CORRELATION_KEYS:
        val = entities.get(k)
        if isinstance(val, str) and val.strip():
            result[k] = val.strip().lower()
    return result


def persist_finding_and_correlate(db: Session, finding: FindingSchema) -> EvidenceRecord:
    """Persist a specialist agent finding and run cross-agent correlation."""
    ev_row = EvidenceRecord(
        evidence_id=finding.evidence_id,
        finding_id=finding.finding_id,
        agent_name=finding.agent_name,
        organisation_id=finding.organisation_id,
        source_id=finding.source_id,
        data_origin=finding.data_origin,
        finding_type=finding.finding_type,
        severity=finding.severity,
        confidence=finding.confidence,
        confidence_method=finding.confidence_method,
        event_time=finding.event_time,
        observed_at=finding.observed_at,
        title=finding.title,
        summary=finding.summary,
        raw_excerpt=finding.raw_excerpt,
        entities_json=json.dumps(finding.entities),
        limitations_json=json.dumps(finding.limitations),
        method=finding.method,
        hash_ref=finding.hash_ref,
        incident_id=finding.incident_id,
        investigation_id=finding.investigation_id,
        task_id=finding.task_id,
        analysis_status=finding.analysis_status,
        schema_version=finding.schema_version,
    )
    db.add(ev_row)

    agent = db.query(AgentStatusRecord).filter(AgentStatusRecord.agent_name == finding.agent_name).first()
    if agent:
        agent.tasks_completed += 1
        agent.last_heartbeat = datetime.now(timezone.utc)

    # Attempt entity + temporal correlation with recent evidence
    new_keys = _extract_key_values(finding.entities)
    if new_keys and not ev_row.incident_id:
        cutoff = finding.event_time - timedelta(hours=24)
        candidates = (
            db.query(EvidenceRecord)
            .filter(
                EvidenceRecord.organisation_id == finding.organisation_id,
                EvidenceRecord.event_time >= cutoff,
                EvidenceRecord.finding_id != finding.finding_id,
            )
            .all()
        )
        matched_records: list[EvidenceRecord] = []
        matched_keys: set[str] = set()
        for cand in candidates:
            cand_entities = json.loads(cand.entities_json or "{}")
            cand_keys = _extract_key_values(cand_entities)
            overlap = {k for k in new_keys if k in cand_keys and new_keys[k] == cand_keys[k]}
            if overlap:
                matched_records.append(cand)
                matched_keys.update(overlap)

        existing_inc_id = next((r.incident_id for r in matched_records if r.incident_id), None)
        if existing_inc_id:
            inc = (
                db.query(IncidentRecord)
                .filter(
                    IncidentRecord.incident_id == existing_inc_id,
                    IncidentRecord.organisation_id == finding.organisation_id,
                )
                .first()
            )
            if inc:
                ev_row.incident_id = inc.incident_id
                agents = set(json.loads(inc.related_agents_json or "[]"))
                agents.add(finding.agent_name)
                inc.related_agents_json = json.dumps(sorted(agents))
                if SEV_ORDER.get(finding.severity, 0) > SEV_ORDER.get(inc.severity, 0):
                    inc.severity = finding.severity
                inc.updated_at = datetime.now(timezone.utc)
                history = json.loads(inc.audit_history_json or "[]")
                history.append(
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "actor": "ERI Coordinator",
                        "action": "evidence_correlated",
                        "details": f"Linked {finding.finding_id} ({finding.agent_name}) via {', '.join(sorted(matched_keys))}",
                    }
                )
                inc.audit_history_json = json.dumps(history)
        elif matched_records or finding.severity in ("high", "critical"):
            all_linked = matched_records + [ev_row]
            agents = sorted({r.agent_name for r in all_linked})
            if len(agents) >= 2 or finding.severity in ("high", "critical"):
                inc_id = f"INC-2026-{uuid.uuid4().hex[:3].upper()}"
                max_sev = max((r.severity for r in all_linked), key=lambda s: SEV_ORDER.get(s, 0))
                coverage_score = round(min(0.95, 0.45 + 0.12 * len(agents) + 0.08 * len(matched_keys)), 2)
                affected = new_keys.get("user") or new_keys.get("device") or new_keys.get("domain") or "Organisation Asset"
                inc = IncidentRecord(
                    incident_id=inc_id,
                    organisation_id=finding.organisation_id,
                    title=finding.title if len(agents) == 1 else f"Correlated multi-agent alert involving {affected}",
                    category="multi_agent_correlation" if len(agents) > 1 else finding.finding_type,
                    severity=max_sev,
                    confidence=round(coverage_score * 100, 1),
                    confidence_method="deterministic_entity_and_agent_coverage",
                    status="new",
                    affected_entity=affected,
                    related_agents_json=json.dumps(agents),
                    summary_what=f"ERI Coordinator grouped {len(all_linked)} finding(s) across {len(agents)} agent(s).",
                    summary_why="; ".join(r.summary for r in all_linked if r.summary)[:600],
                    summary_assets=affected,
                    summary_confirmed=f"Observed shared entities: {', '.join(sorted(matched_keys)) or 'single-agent high-severity trigger'}.",
                    summary_uncertain="Causal link between independent observations requires analyst verification.",
                    recommended_actions_json=json.dumps(
                        [
                            {
                                "id": f"ACT-{uuid.uuid4().hex[:4].upper()}",
                                "title": f"Review evidence for {affected}",
                                "priority": "High" if max_sev in ("high", "critical") else "Medium",
                                "reason": "Verify correlated observations before taking containment action.",
                                "expected_outcome": "Confirm or rule out active compromise.",
                                "approval_required": True,
                                "execution_status": "pending_approval",
                            }
                        ]
                    ),
                    audit_history_json=json.dumps(
                        [
                            {
                                "timestamp": datetime.now(timezone.utc).isoformat(),
                                "actor": "ERI Coordinator",
                                "action": "incident_created",
                                "details": f"Created from {len(all_linked)} finding(s).",
                            }
                        ]
                    ),
                )
                db.add(inc)
                for r in all_linked:
                    r.incident_id = inc_id

    db.commit()
    db.refresh(ev_row)

    # Persist observed/inferred EvidenceLinkRecord edges and update investigation conflicts if linked
    if ev_row.incident_id or ev_row.investigation_id:
        evidence_query = db.query(EvidenceRecord).filter(
            EvidenceRecord.organisation_id == ev_row.organisation_id
        )
        if ev_row.incident_id:
            evidence_query = evidence_query.filter(EvidenceRecord.incident_id == ev_row.incident_id)
        else:
            evidence_query = evidence_query.filter(
                EvidenceRecord.investigation_id == ev_row.investigation_id
            )
        inc_evidence = evidence_query.all()
        analysis = detect_duplicate_and_conflicting_evidence(inc_evidence)
        if ev_row.investigation_id and analysis["conflicts"]:
            inv_row = (
                db.query(InvestigationRecord)
                .filter(
                    InvestigationRecord.investigation_id == ev_row.investigation_id,
                    InvestigationRecord.organisation_id == ev_row.organisation_id,
                )
                .first()
            )
            if inv_row:
                inv_row.conflicting_findings_json = json.dumps(analysis["conflicts"])
        entities = json.loads(ev_row.entities_json or "{}")
        link_pairs: list[tuple[str, str, str, str, float, str]] = []
        sender = entities.get("sender")
        user = entities.get("user")
        file_name = entities.get("file") or entities.get("file_hash")
        domain = entities.get("domain")
        ip = entities.get("ip")
        device = entities.get("device")
        if sender and user:
            link_pairs.append((f"user:{sender}", f"user:{user}", "Sent to", "observed", 0.95, f"Observed in {ev_row.finding_id}"))
        if file_name and user:
            link_pairs.append((f"file:{file_name}", f"user:{user}", "Associated with", "inferred", 0.70, f"Inferred user-file link in {ev_row.finding_id}"))
        if device and domain:
            link_pairs.append((f"device:{device}", f"domain:{domain}", "Connected to", "observed", 0.90, f"Observed in {ev_row.finding_id}"))
        if device and ip:
            link_pairs.append((f"device:{device}", f"ip:{ip}", "Connected to", "observed", 0.90, f"Observed in {ev_row.finding_id}"))
        for src_n, dst_n, rel, kind, conf, rsn in link_pairs:
            db.add(
                EvidenceLinkRecord(
                    link_id=f"LNK-{uuid.uuid4().hex[:8].upper()}",
                    organisation_id=ev_row.organisation_id,
                    investigation_id=ev_row.investigation_id,
                    incident_id=ev_row.incident_id,
                    source_node=src_n[:160],
                    target_node=dst_n[:160],
                    relationship_type=rel,
                    link_kind=kind,
                    confidence=conf,
                    reason=rsn,
                    source_finding_id=ev_row.finding_id,
                )
            )
        db.commit()

    return ev_row


def build_correlation_graph(
    db: Session,
    incident_id: str | None = None,
    organisation_id: str | None = None,
) -> dict[str, Any]:
    """Build entity relationship graph distinguishing observed vs inferred links."""
    query = db.query(EvidenceRecord)
    if organisation_id:
        query = query.filter(EvidenceRecord.organisation_id == organisation_id)
    if incident_id:
        query = query.filter(EvidenceRecord.incident_id == incident_id)
    records = query.order_by(EvidenceRecord.event_time.asc()).limit(100).all()

    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def add_node(node_id: str, label: str, kind: str, meta: dict[str, Any] | None = None) -> None:
        if node_id not in nodes:
            nodes[node_id] = {"id": node_id, "label": label, "kind": kind, "meta": meta or {}}

    def add_edge(src: str, dst: str, label: str, link_kind: str, reason: str = "") -> None:
        key = (src, dst, label)
        if key not in seen_edges and src != dst:
            seen_edges.add(key)
            edges.append(
                {
                    "id": f"e-{len(edges)+1}",
                    "source": src,
                    "target": dst,
                    "label": label,
                    "link_kind": link_kind,
                    "reason": reason or f"{label} ({link_kind})",
                }
            )

    for r in records:
        entities = json.loads(r.entities_json or "{}")
        user = entities.get("user")
        sender = entities.get("sender")
        file_name = entities.get("file") or entities.get("file_hash")
        domain = entities.get("domain")
        ip = entities.get("ip")
        device = entities.get("device")

        if r.incident_id:
            add_node(f"inc:{r.incident_id}", r.incident_id, "incident", {"finding": r.finding_id})
        if user:
            add_node(f"user:{user}", str(user), "user", {"agent": r.agent_name})
        if sender:
            add_node(f"user:{sender}", str(sender), "user", {"role": "external_sender"})
        if file_name:
            add_node(f"file:{file_name}", str(file_name)[:28], "file", {"hash": r.hash_ref})
        if domain:
            add_node(f"domain:{domain}", str(domain), "domain", {"agent": r.agent_name})
        if ip:
            add_node(f"ip:{ip}", str(ip), "ip", {"agent": r.agent_name})
        if device:
            add_node(f"device:{device}", str(device), "device", {"agent": r.agent_name})

        if sender and user:
            add_edge(f"user:{sender}", f"user:{user}", "Sent to", "observed", f"Direct email delivery observed in {r.finding_id}")
        if file_name and sender:
            add_edge(f"file:{file_name}", f"user:{sender}", "Attached to", "observed", f"Attachment observed in {r.finding_id}")
        if file_name and user:
            add_edge(f"file:{file_name}", f"user:{user}", "Downloaded by", "inferred", f"Inferred user-file association from {r.finding_id}")
        if file_name and domain:
            add_edge(f"file:{file_name}", f"domain:{domain}", "Embedded URL", "observed", f"URL domain extracted from file in {r.finding_id}")
        if device and domain:
            add_edge(f"device:{device}", f"domain:{domain}", "Connected to", "observed", f"Network connection observed in {r.finding_id}")
        if device and ip:
            add_edge(f"device:{device}", f"ip:{ip}", "Connected to", "observed", f"IP flow observed in {r.finding_id}")
        if user and device:
            add_edge(f"user:{user}", f"device:{device}", "Authenticated as", "observed", f"User session on device in {r.finding_id}")
        if r.incident_id:
            primary = user or file_name or domain or ip or device
            if primary:
                prefix = (
                    "user" if primary == user else "file" if primary == file_name else "domain" if primary == domain else "ip" if primary == ip else "device"
                )
                add_edge(f"{prefix}:{primary}", f"inc:{r.incident_id}", "Observed on", "observed", f"Finding {r.finding_id} ({r.agent_name}) linked to {r.incident_id}")

    return {"nodes": list(nodes.values()), "edges": edges}


def explain_incident_correlations(evidence: list[EvidenceRecord]) -> list[dict[str, Any]]:
    """Return structured, explainable reasons why findings in an incident are connected."""
    explanations: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str, str]] = set()

    for idx, left in enumerate(evidence):
        left_keys = _extract_key_values(json.loads(left.entities_json or "{}"))
        for right in evidence[idx + 1 :]:
            right_keys = _extract_key_values(json.loads(right.entities_json or "{}"))
            overlap = sorted(k for k in left_keys if k in right_keys and left_keys[k] == right_keys[k])
            for key in overlap:
                pair_id = (left.finding_id, right.finding_id, key)
                if pair_id in seen_pairs:
                    continue
                seen_pairs.add(pair_id)
                val = left_keys[key]
                explanations.append(
                    {
                        "source_finding": left.finding_id,
                        "target_finding": right.finding_id,
                        "source_agent": left.agent_name,
                        "target_agent": right.agent_name,
                        "shared_entity_type": key,
                        "shared_entity_value": val,
                        "link_kind": "observed",
                        "reason": (
                            f"Exact {key} match ('{val}') observed in both "
                            f"{left.finding_id} ({left.agent_name}) and {right.finding_id} ({right.agent_name})."
                        ),
                    }
                )
            if not overlap and left.agent_name != right.agent_name:
                delta_hours = abs((right.event_time - left.event_time).total_seconds()) / 3600.0
                if delta_hours <= 24.0:
                    pair_id = (left.finding_id, right.finding_id, "temporal")
                    if pair_id not in seen_pairs:
                        seen_pairs.add(pair_id)
                        explanations.append(
                            {
                                "source_finding": left.finding_id,
                                "target_finding": right.finding_id,
                                "source_agent": left.agent_name,
                                "target_agent": right.agent_name,
                                "shared_entity_type": "temporal_window",
                                "shared_entity_value": f"{delta_hours:.1f}h",
                                "link_kind": "inferred",
                                "reason": (
                                    f"Inferred temporal proximity ({delta_hours:.1f}h apart) within the same "
                                    f"incident between {left.finding_id} and {right.finding_id}."
                                ),
                            }
                        )
    return explanations
