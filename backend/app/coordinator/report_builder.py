"""13-Section Mini-SOC Final Investigation & Incident Report Builder."""
from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from app.coordinator.correlation import (
    build_correlation_graph,
    detect_duplicate_and_conflicting_evidence,
    explain_incident_correlations,
)
from app.coordinator.risk import calculate_incident_risk
from app.models.db_models import (
    AuditEventRecord,
    EvidenceRecord,
    IncidentRecord,
    InvestigationRecord,
    ResponseActionRecord,
)


def build_incident_report(db: Session, incident_id: str, organisation_id: str) -> dict[str, Any]:
    inc = (
        db.query(IncidentRecord)
        .filter(
            IncidentRecord.incident_id == incident_id,
            IncidentRecord.organisation_id == organisation_id,
        )
        .first()
    )
    if not inc:
        raise ValueError("Incident not found")

    ev_rows = (
        db.query(EvidenceRecord)
        .filter(EvidenceRecord.incident_id == incident_id)
        .order_by(EvidenceRecord.event_time.asc())
        .all()
    )
    inv = (
        db.query(InvestigationRecord)
        .filter(InvestigationRecord.investigation_id == inc.investigation_id)
        .first()
        if inc.investigation_id
        else None
    )
    actions = (
        db.query(ResponseActionRecord)
        .filter(ResponseActionRecord.incident_id == incident_id)
        .all()
    )
    audits = (
        db.query(AuditEventRecord)
        .filter(AuditEventRecord.incident_id == incident_id)
        .order_by(AuditEventRecord.timestamp.asc())
        .all()
    )

    risk = calculate_incident_risk(ev_rows, explicit_confidence=inc.confidence)
    graph = build_correlation_graph(db, incident_id=incident_id, organisation_id=organisation_id)
    explanations = explain_incident_correlations(ev_rows)
    dup_conflict = detect_duplicate_and_conflicting_evidence(ev_rows)
    missing_telemetry = json.loads(inv.missing_telemetry_json or "[]") if inv else []

    report = {
        "incident_id": inc.incident_id,
        "investigation_id": inc.investigation_id,
        "1_executive_summary": {
            "title": inc.title,
            "severity": inc.severity,
            "risk_score": risk["risk_score"],
            "risk_level": risk["risk_level"],
            "status": inc.status,
            "affected_entity": inc.affected_entity,
            "what_happened": inc.summary_what,
        },
        "2_initial_alert": {
            "category": inc.category,
            "initial_event_type": inv.initial_event_type if inv else inc.category,
            "created_at": inc.created_at.isoformat(),
        },
        "3_investigation_timeline": [
            {
                "event_time": e.event_time.isoformat(),
                "agent": e.agent_name,
                "finding_id": e.finding_id,
                "title": e.title,
                "severity": e.severity,
            }
            for e in ev_rows
        ],
        "4_agents_involved": sorted({e.agent_name for e in ev_rows}),
        "5_findings": [
            {
                "finding_id": e.finding_id,
                "agent_name": e.agent_name,
                "severity": e.severity,
                "confidence": e.confidence,
                "title": e.title,
                "summary": e.summary,
                "analysis_status": e.analysis_status,
            }
            for e in ev_rows
        ],
        "6_evidence_references": [
            {
                "evidence_id": e.evidence_id,
                "finding_id": e.finding_id,
                "source_id": e.source_id,
                "hash_ref": e.hash_ref,
                "method": e.method,
            }
            for e in ev_rows
        ],
        "7_correlation_graph": {"graph": graph, "explanations": explanations},
        "8_risk_assessment": risk,
        "9_missing_or_conflicting_evidence": {
            "missing_telemetry": missing_telemetry,
            "conflicting_findings": dup_conflict["conflicts"],
            "duplicates_suppressed": dup_conflict["duplicates"],
        },
        "10_recommended_response": [
            {
                "action_id": a.action_id,
                "action_type": a.action_type,
                "title": a.title,
                "priority": a.priority,
                "risk_impact": a.risk_impact,
                "approval_required": a.approval_required,
                "approval_status": a.approval_status,
            }
            for a in actions
        ],
        "11_approval_and_action_history": [
            {
                "timestamp": a.timestamp.isoformat(),
                "actor": a.actor,
                "event_type": a.event_type,
                "details": a.details,
            }
            for a in audits
        ]
        or json.loads(inc.audit_history_json or "[]"),
        "12_verification_result": [
            {
                "action_id": a.action_id,
                "verification_status": a.verification_status,
                "verification_details": a.verification_details,
            }
            for a in actions
        ],
        "13_final_incident_status": {
            "incident_status": inc.status,
            "investigation_status": inv.status if inv else None,
            "resolution_summary": inc.resolution_summary,
        },
    }

    md_lines = [
        f"# ERI Final Investigation Report — {inc.incident_id}",
        f"**Title:** {inc.title}",
        f"**Severity:** {inc.severity.upper()} | **Risk Score:** {risk['risk_score']} ({risk['risk_level']}) | **Status:** {inc.status}",
        f"**Affected Entity:** {inc.affected_entity}",
        "",
        "## 1. Executive Summary",
        inc.summary_what,
        "",
        "## 2. Initial Alert",
        f"- Category: {inc.category} | Created: {inc.created_at.isoformat()}",
        "",
        "## 3. Investigation Timeline & 4. Agents Involved",
        f"- Agents Involved: {', '.join(report['4_agents_involved']) or 'None'}",
    ]
    for item in report["3_investigation_timeline"]:
        md_lines.append(f"- [{item['event_time']}] ({item['agent']}) {item['finding_id']}: {item['title']} [{item['severity']}]")
    md_lines.extend(
        [
            "",
            "## 5. Findings & 6. Evidence References",
        ]
    )
    for f in report["5_findings"]:
        md_lines.append(f"- **{f['finding_id']}** ({f['agent_name']}): {f['summary']}")
    md_lines.extend(
        [
            "",
            "## 7. Correlation Graph",
            f"- Nodes: {len(graph['nodes'])}, Edges: {len(graph['edges'])}",
            "",
            "## 8. Risk Assessment",
            f"- {risk['risk_breakdown']['explanation']}",
            "",
            "## 9. Missing or Conflicting Evidence",
            f"- Missing telemetry: {missing_telemetry or 'None reported'}",
            f"- Conflicting findings: {len(dup_conflict['conflicts'])}",
            "",
            "## 10. Recommended Response & 11. Approval/Action History",
        ]
    )
    for a in actions:
        md_lines.append(f"- [{a.action_id}] {a.title} | approval={a.approval_status} | exec={a.execution_status} | verify={a.verification_status}")
    md_lines.extend(
        [
            "",
            "## 12. Verification Result & 13. Final Status",
            f"- Incident Status: {inc.status}",
            f"- Resolution Summary: {inc.resolution_summary or 'Pending final verification'}",
        ]
    )
    report["markdown"] = "\n".join(md_lines)
    return report
