"""AgentRegistry, AgentCapabilityRegistry, and Specialist Agent Wrappers."""
from __future__ import annotations

import re
import uuid
from typing import Any

from app.agents.base import AgentCapability, AgentContext, AgentExecutionResult, BaseAgent
from app.agents.email_agent.analyzer import analyze_email
from app.agents.file_agent.analyzer import analyze_file
from app.agents.log_agent.analyzer import analyze_log_events
from app.agents.network_agent.analyzer import analyze_network_events
from app.schemas.finding import FindingSchema
from app.schemas.soc import AgentTaskProposal, AnalysisStatus, SecurityIndicator

URL_DOMAIN_RE = re.compile(r"https?://([^/:?#\s]+)", re.IGNORECASE)
BENIGN_INTERNAL_DOMAINS = {"localhost", "127.0.0.1", "acme-sme.local", "eri-sec.local", "example.com"}
DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
HIGH_RISK_SEVERITIES = {"medium", "high", "critical"}


def _is_external_domain(dom: str) -> bool:
    d = dom.strip().lower().rstrip(".")
    return bool(d and d not in BENIGN_INTERNAL_DOMAINS and not d.endswith(".local") and DOMAIN_RE.match(d))


def _new_proposal(
    investigation_id: str,
    from_agent: str,
    target_agent: str,
    indicator_type: str,
    indicator_value: str,
    reason: str,
    priority: str,
    depth: int,
    payload: dict[str, Any],
) -> AgentTaskProposal:
    return AgentTaskProposal(
        proposal_id=f"PROP-{uuid.uuid4().hex[:8].upper()}",
        investigation_id=investigation_id,
        from_agent=from_agent,
        target_agent=target_agent,
        indicator_type=indicator_type,
        indicator_value=indicator_value[:240],
        reason=reason,
        priority=priority,
        depth=depth,
        payload=payload,
    )


class EmailSpecialistAgent(BaseAgent):
    capability = AgentCapability(
        agent_name="email_security",
        display_name="Email Security Agent",
        supported_event_types=["email"],
        supported_indicator_types=["email", "sender", "domain", "url"],
        allowed_tools=["parse_eml", "score_sender", "score_urls", "score_content", "extract_attachments"],
        allowed_delegation_targets=["file_security", "network_security", "log_analysis"],
        description="Phishing, BEC, header auth, URL, and attachment identification.",
    )

    def execute(self, payload: dict[str, Any], context: AgentContext) -> AgentExecutionResult:
        res = analyze_email(
            raw_eml=payload.get("raw_eml"),
            sender=payload.get("sender"),
            recipient=payload.get("recipient"),
            subject=payload.get("subject"),
            body=payload.get("body"),
            auth_results_header=payload.get("auth_results_header"),
            organisation_id=context.organisation_id,
            source_id=payload.get("source_id", f"SRC-INV-{context.investigation_id}"),
        )
        finding: FindingSchema = res["finding"]
        finding.investigation_id = context.investigation_id
        finding.task_id = context.task_id

        proposals: list[AgentTaskProposal] = []
        indicators: list[SecurityIndicator] = []
        missing: list[str] = []

        details = res.get("email_details", {})
        recipient = details.get("recipient") or payload.get("recipient") or ""
        sender = details.get("sender") or payload.get("sender") or ""
        if sender:
            indicators.append(SecurityIndicator(indicator_type="email", value=sender, source_agent="email_security"))
        if recipient:
            indicators.append(SecurityIndicator(indicator_type="user", value=recipient, source_agent="email_security"))

        # Propose File Agent inspection for every attachment payload
        for att in res.get("attachment_payloads", []):
            proposals.append(
                _new_proposal(
                    context.investigation_id,
                    "email_security",
                    "file_security",
                    "attachment",
                    att["filename"],
                    f"Inspect email attachment '{att['filename']}' extracted from {finding.finding_id}.",
                    "high" if finding.severity in ("high", "critical") else "medium",
                    context.depth + 1,
                    {
                        "filename": att["filename"],
                        "content": att["content"],
                        "recipient": recipient,
                        "device": payload.get("device") or "",
                        "endpoint_events": payload.get("endpoint_events"),
                        "verify_endpoint": payload.get("verify_endpoint", False),
                        "source_id": f"SRC-EMAIL-ATT-{context.investigation_id}",
                    },
                )
            )

        # Propose Network Agent investigation for extracted URLs/domains when risk >= medium
        raw_urls = details.get("urls", [])
        for u in raw_urls:
            m = URL_DOMAIN_RE.search(u)
            if not m:
                continue
            dom = m.group(1).lower()
            indicators.append(SecurityIndicator(indicator_type="domain", value=dom, source_agent="email_security"))
            if finding.severity in HIGH_RISK_SEVERITIES or res.get("attachment_payloads"):
                matching_net_events = [
                    ev for ev in (payload.get("network_events") or [])
                    if str(ev.get("domain") or "").lower() == dom
                ]
                proposals.append(
                    _new_proposal(
                        context.investigation_id,
                        "email_security",
                        "network_security",
                        "domain",
                        dom,
                        f"Investigate domain '{dom}' extracted from suspicious email {finding.finding_id}.",
                        "high" if finding.severity in ("high", "critical") else "medium",
                        context.depth + 1,
                        {
                            "events": matching_net_events,
                            "domain": dom,
                            "device": payload.get("device") or "",
                            "endpoint_events": payload.get("endpoint_events"),
                            "verify_endpoint": payload.get("verify_endpoint", False),
                            "source_id": f"SRC-EMAIL-NET-{context.investigation_id}",
                        },
                    )
                )

        # Propose Log Agent verification when endpoint events or org endpoint telemetry exist
        endpoint_events = payload.get("endpoint_events")
        target_host_or_user = payload.get("device") or recipient
        if (endpoint_events or (finding.severity in ("high", "critical") and target_host_or_user and (context.org_recent_endpoint_events or payload.get("verify_endpoint")))):
            proposals.append(
                _new_proposal(
                    context.investigation_id,
                    "email_security",
                    "log_analysis",
                    "device" if payload.get("device") else "user",
                    str(target_host_or_user or "endpoint"),
                    f"Verify endpoint/auth log activity related to suspicious email {finding.finding_id}.",
                    "high" if finding.severity in ("high", "critical") else "medium",
                    context.depth + 1,
                    {
                        "events": endpoint_events or [],
                        "user": recipient,
                        "device": payload.get("device") or "",
                        "source_id": f"SRC-EMAIL-LOG-{context.investigation_id}",
                    },
                )
            )

        if not details.get("reported_auth_results"):
            missing.append("Email Authentication-Results header absent")

        return AgentExecutionResult(
            finding=finding,
            proposals=proposals,
            extracted_indicators=indicators,
            missing_telemetry=missing,
            details=details,
        )


class FileSpecialistAgent(BaseAgent):
    capability = AgentCapability(
        agent_name="file_security",
        display_name="File Security Agent",
        supported_event_types=["file", "attachment"],
        supported_indicator_types=["file", "file_hash", "attachment", "domain"],
        allowed_tools=["quarantine_store", "sha256_hash", "magic_byte_check", "yara_static_scan", "zip_inspect"],
        allowed_delegation_targets=["network_security", "log_analysis"],
        description="Safe static inspection, quarantine, SHA-256, magic-byte, and YARA-style scanning.",
    )

    def execute(self, payload: dict[str, Any], context: AgentContext) -> AgentExecutionResult:
        content = payload.get("content", b"")
        if isinstance(content, str):
            content = content.encode("utf-8", errors="ignore")
        filename = payload.get("filename", "sample.bin")
        res = analyze_file(
            filename=filename,
            content=content,
            organisation_id=context.organisation_id,
            source_id=payload.get("source_id", f"SRC-FILE-{context.investigation_id}"),
        )
        finding: FindingSchema = res["finding"]
        finding.investigation_id = context.investigation_id
        finding.task_id = context.task_id
        if payload.get("recipient"):
            finding.entities["user"] = payload["recipient"]
        if payload.get("device"):
            finding.entities["device"] = payload["device"]

        details = res.get("file_details", {})
        proposals: list[AgentTaskProposal] = []
        indicators: list[SecurityIndicator] = [
            SecurityIndicator(indicator_type="file_hash", value=details.get("sha256", ""), source_agent="file_security"),
            SecurityIndicator(indicator_type="file", value=filename, source_agent="file_security"),
        ]

        for u in details.get("extracted_urls", []):
            m = URL_DOMAIN_RE.search(u)
            if m:
                dom = m.group(1).lower()
                indicators.append(SecurityIndicator(indicator_type="domain", value=dom, source_agent="file_security"))
                if _is_external_domain(dom):
                    proposals.append(
                        _new_proposal(
                            context.investigation_id,
                            "file_security",
                            "network_security",
                            "domain",
                            dom,
                            f"Check domain '{dom}' embedded inside file '{filename}'.",
                            "high" if finding.severity in ("high", "critical") else "medium",
                            context.depth + 1,
                            {
                                "events": [],
                                "domain": dom,
                                "source_id": f"SRC-FILE-NET-{context.investigation_id}",
                            },
                        )
                    )

        # If suspicious file and host endpoint events or org endpoint telemetry exist, propose log check
        if finding.severity in HIGH_RISK_SEVERITIES and (
            payload.get("endpoint_events")
            or (
                finding.severity in ("high", "critical")
                and (payload.get("recipient") or payload.get("device"))
                and (context.org_recent_endpoint_events or payload.get("verify_endpoint"))
            )
        ):
            target_val = payload.get("device") or payload.get("recipient") or details.get("sha256", filename)
            proposals.append(
                _new_proposal(
                    context.investigation_id,
                    "file_security",
                    "log_analysis",
                    "device" if payload.get("device") else "user",
                    str(target_val),
                    f"Corroborate whether malicious file '{filename}' executed on endpoint '{target_val}'.",
                    "high",
                    context.depth + 1,
                    {
                        "events": payload.get("endpoint_events") or [],
                        "device": payload.get("device") or "",
                        "user": payload.get("recipient") or "",
                        "source_id": f"SRC-FILE-LOG-{context.investigation_id}",
                    },
                )
            )

        return AgentExecutionResult(
            finding=finding,
            proposals=proposals,
            extracted_indicators=indicators,
            details=details,
        )


class NetworkSpecialistAgent(BaseAgent):
    capability = AgentCapability(
        agent_name="network_security",
        display_name="Network Security Agent",
        supported_event_types=["network", "zeek", "flow"],
        supported_indicator_types=["domain", "ip", "url"],
        allowed_tools=[
            "analyze_pcap",
            "detect_beaconing",
            "check_ip_reputation",
            "find_related_hosts",
            "analyze_ports",
            "analyze_dns",
            "search_network_logs",
            "request_log_agent_investigation",
            "get_mitre_context",
        ],
        allowed_delegation_targets=["log_analysis", "email_security"],
        description="Bounded 7-step network flow, DNS entropy, beaconing, port scan, and MITRE investigation.",
    )

    def execute(self, payload: dict[str, Any], context: AgentContext) -> AgentExecutionResult:
        events = payload.get("events") or []
        verification_outcome: str | None = None
        target_domain = str(payload.get("domain") or "").strip().lower()
        target_ip = str(payload.get("ip") or "").strip()

        if not events and (target_domain or target_ip):
            matched_sessions = [
                s for s in context.org_network_sessions
                if (target_domain and str(s.get("domain") or "").lower() == target_domain)
                or (target_ip and str(s.get("dst_ip") or "") == target_ip)
            ]
            if matched_sessions:
                events = matched_sessions
                verification_outcome = "Confirmed by available evidence"

        if not events:
            verification_outcome = (
                "Not observed in collected telemetry"
                if context.org_network_sessions
                else "Insufficient telemetry"
            )
            now_finding = FindingSchema(
                finding_id=f"N-{uuid.uuid4().hex[:6].upper()}",
                evidence_id=f"EVID-{uuid.uuid4().hex[:6].upper()}",
                agent_name="network_security",
                organisation_id=context.organisation_id,
                source_id=payload.get("source_id", f"SRC-NET-{context.investigation_id}"),
                finding_type="insufficient_network_telemetry",
                severity="informational",
                confidence="low",
                confidence_method="telemetry_completeness_check",
                event_time=FindingSchema.model_fields["event_time"].default_factory() if hasattr(FindingSchema.model_fields["event_time"], "default_factory") and FindingSchema.model_fields["event_time"].default_factory else __import__("datetime").datetime.now(__import__("datetime").timezone.utc),
                observed_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
                title="Network investigation: no flow events supplied",
                summary=(
                    "Related telemetry not observed or not available. "
                    "An indicator was extracted from upstream evidence, but no matching network flow or DNS event was found."
                    if (target_domain or target_ip)
                    else "Related telemetry not observed or not available. No network flow or DNS event was supplied."
                ),
                entities={"domain": target_domain} if target_domain else ({"ip": target_ip} if target_ip else {}),
                limitations=["Related telemetry not observed or not available."],
                method="telemetry_validation",
                investigation_id=context.investigation_id,
                task_id=context.task_id,
                analysis_status=AnalysisStatus.INSUFFICIENT_DATA.value,
            )
            return AgentExecutionResult(
                finding=now_finding,
                missing_telemetry=["Related telemetry not observed or not available."],
                verification_outcome=verification_outcome,
            )

        res = analyze_network_events(
            events=events,
            organisation_id=context.organisation_id,
            source_id=payload.get("source_id", f"SRC-NET-{context.investigation_id}"),
        )
        finding: FindingSchema = res["finding"]
        finding.investigation_id = context.investigation_id
        finding.task_id = context.task_id
        if verification_outcome is None:
            verification_outcome = (
                "Confirmed by available evidence" if res.get("anomalies") else "Partially supported"
            )

        proposals: list[AgentTaskProposal] = []
        indicators: list[SecurityIndicator] = []
        missing: list[str] = []
        for ev in events:
            if ev.get("domain"):
                indicators.append(SecurityIndicator(indicator_type="domain", value=str(ev["domain"]), source_agent="network_security"))
            if ev.get("dst_ip"):
                indicators.append(SecurityIndicator(indicator_type="ip", value=str(ev["dst_ip"]), source_agent="network_security"))
            if ev.get("src_ip"):
                indicators.append(SecurityIndicator(indicator_type="ip", value=str(ev["src_ip"]), source_agent="network_security"))

        # Dynamic delegation: if network anomalies detected, propose Endpoint Log corroboration
        if res.get("anomalies") or finding.severity in HIGH_RISK_SEVERITIES:
            src_host = events[0].get("device") or events[0].get("src_ip") or payload.get("device") or "unknown-host"
            user_val = events[0].get("user") or ""
            endpoint_events = payload.get("endpoint_events")
            if not endpoint_events and (events[0].get("process") or events[0].get("command_line")):
                endpoint_events = events
            if endpoint_events or ((events[0].get("device") or payload.get("device")) and (context.org_recent_endpoint_events or payload.get("verify_endpoint"))):
                proposals.append(
                    _new_proposal(
                        context.investigation_id,
                        "network_security",
                        "log_analysis",
                        "device" if (events[0].get("device") or payload.get("device")) else "ip",
                        str(src_host),
                        f"Network anomalies ({len(res.get('anomalies', []))}) observed; corroborate host process/auth logs for {src_host}.",
                        "high" if finding.severity in ("high", "critical") else "medium",
                        context.depth + 1,
                        {"events": endpoint_events or [], "device": str(src_host), "user": user_val, "source_id": f"SRC-NET-LOG-{context.investigation_id}"},
                    )
                )

        return AgentExecutionResult(
            finding=finding,
            proposals=proposals,
            extracted_indicators=indicators,
            verification_outcome=verification_outcome,
            details={
                "anomalies": res.get("anomalies", []),
                "investigation_trace": res.get("investigation_trace", []),
                "soc_report": res.get("soc_report", {}),
            },
        )


class EndpointLogSpecialistAgent(BaseAgent):
    capability = AgentCapability(
        agent_name="log_analysis",
        display_name="Log Analysis Agent",
        supported_event_types=["endpoint_log", "auth", "process"],
        supported_indicator_types=["user", "device", "process", "ip"],
        allowed_tools=["sigma_process_lineage", "powershell_obfuscation_check", "auth_sequence_check"],
        allowed_delegation_targets=["network_security", "file_security"],
        description="Endpoint process lineage, PowerShell obfuscation, privilege escalation, and auth sequence analysis.",
    )

    def execute(self, payload: dict[str, Any], context: AgentContext) -> AgentExecutionResult:
        events = payload.get("events") or []
        target_user = str(payload.get("user") or "").strip().lower()
        target_device = str(payload.get("device") or "").strip().lower()
        if not events:
            matched_logs = [
                ev for ev in context.org_recent_endpoint_events
                if (target_user and str(ev.get("entities", {}).get("user") or "").lower() == target_user)
                or (target_device and str(ev.get("entities", {}).get("device") or "").lower() == target_device)
            ]
            verification_outcome = (
                "Confirmed by available evidence"
                if any(m.get("severity") in ("medium", "high", "critical") for m in matched_logs)
                else ("Not observed in collected telemetry" if context.org_recent_endpoint_events else "Insufficient telemetry")
            )
            now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
            finding = FindingSchema(
                finding_id=f"L-{uuid.uuid4().hex[:6].upper()}",
                evidence_id=f"EVID-{uuid.uuid4().hex[:6].upper()}",
                agent_name="log_analysis",
                organisation_id=context.organisation_id,
                source_id=payload.get("source_id", f"SRC-LOG-{context.investigation_id}"),
                finding_type="endpoint_corroboration" if matched_logs else "insufficient_endpoint_telemetry",
                severity="medium" if any(m.get("severity") in ("high", "critical") for m in matched_logs) else "informational",
                confidence="medium" if matched_logs else "low",
                confidence_method="telemetry_completeness_check",
                event_time=now,
                observed_at=now,
                title=(
                    f"Endpoint log verification: {len(matched_logs)} matching record(s)"
                    if matched_logs
                    else "Endpoint log investigation: no endpoint events supplied"
                ),
                summary=(
                    f"Verified against {len(matched_logs)} recent org endpoint log finding(s): {matched_logs[0].get('summary', '')}"
                    if matched_logs
                    else "Insufficient endpoint telemetry supplied; cannot confirm or rule out host execution."
                ),
                entities={
                    k: v for k, v in (("user", payload.get("user")), ("device", payload.get("device"))) if v
                },
                limitations=[] if matched_logs else ["No real endpoint process or authentication logs available"],
                method="shared_endpoint_telemetry_verification" if matched_logs else "telemetry_validation",
                investigation_id=context.investigation_id,
                task_id=context.task_id,
                analysis_status=AnalysisStatus.COMPLETED.value if matched_logs else AnalysisStatus.INSUFFICIENT_DATA.value,
            )
            return AgentExecutionResult(
                finding=finding,
                missing_telemetry=[] if matched_logs else ["Endpoint process/authentication telemetry missing"],
                verification_outcome=verification_outcome,
            )

        res = analyze_log_events(
            events=events,
            organisation_id=context.organisation_id,
            source_id=payload.get("source_id", f"SRC-LOG-{context.investigation_id}"),
        )
        finding = res["finding"]
        finding.investigation_id = context.investigation_id
        finding.task_id = context.task_id

        proposals: list[AgentTaskProposal] = []
        indicators: list[SecurityIndicator] = []
        missing: list[str] = []
        for ev in events:
            if ev.get("user"):
                indicators.append(SecurityIndicator(indicator_type="user", value=str(ev["user"]), source_agent="log_analysis"))
            if ev.get("device") or ev.get("hostname"):
                indicators.append(SecurityIndicator(indicator_type="device", value=str(ev.get("device") or ev.get("hostname")), source_agent="log_analysis"))
            dst_domain = ev.get("domain")
            dst_ip = ev.get("dst_ip") or ev.get("remote_ip")
            if (dst_domain or dst_ip) and (res.get("detections") or finding.severity in HIGH_RISK_SEVERITIES):
                target = str(dst_domain or dst_ip)
                event_type = str(ev.get("event_type") or "").lower()
                observed_network_event: dict[str, Any] = {}
                for field, aliases in {
                    "src_ip": ("src_ip", "source_ip", "ip"),
                    "dst_ip": ("dst_ip", "remote_ip"),
                    "dst_port": ("dst_port", "remote_port"),
                    "bytes_out": ("bytes_out", "bytes_transferred"),
                    "device": ("device", "hostname"),
                    "user": ("user", "username"),
                }.items():
                    value = next((ev.get(alias) for alias in aliases if ev.get(alias) not in (None, "")), None)
                    if value is not None:
                        observed_network_event[field] = value
                if dst_domain:
                    observed_network_event["domain"] = dst_domain
                has_network_event = (
                    any(observed_network_event.get(key) for key in ("src_ip", "dst_ip", "dst_port"))
                    or "dns" in event_type
                    or "network" in event_type
                )
                proposals.append(
                    _new_proposal(
                        context.investigation_id,
                        "log_analysis",
                        "network_security",
                        "domain" if dst_domain else "ip",
                        target,
                        f"Endpoint record contained destination indicator '{target}'; check for a corroborating connection.",
                        "high",
                        context.depth + 1,
                        {
                            "events": [observed_network_event] if has_network_event else [],
                            "domain": dst_domain,
                            "source_id": f"SRC-LOG-NET-{context.investigation_id}",
                        },
                    )
                )

            # USB / removable-media file activity -> propose File Agent inspection when accessible
            usb_file = ev.get("usb_file_path") or ev.get("file_path")
            file_bytes = ev.get("file_content")
            if usb_file and (file_bytes is not None or "usb" in str(ev.get("event_type", "")).lower()):
                fname = str(usb_file).split("\\")[-1].split("/")[-1] or "usb_sample.bin"
                if file_bytes is not None:
                    proposals.append(
                        _new_proposal(
                            context.investigation_id,
                            "log_analysis",
                            "file_security",
                            "file",
                            fname,
                            f"USB/endpoint file activity observed at '{usb_file}'; inspect file via File Agent.",
                            "high",
                            context.depth + 1,
                            {
                                "filename": fname,
                                "content": file_bytes,
                                "device": ev.get("device") or ev.get("hostname") or "",
                                "recipient": ev.get("user") or "",
                                "source_id": f"SRC-USB-FILE-{context.investigation_id}",
                            },
                        )
                    )
                else:
                    missing.append(f"USB file '{usb_file}' not accessible for static File Agent inspection")

        return AgentExecutionResult(
            finding=finding,
            proposals=proposals,
            extracted_indicators=indicators,
            missing_telemetry=missing,
            details={"detections": res.get("detections", []), "events_processed": res.get("events_processed", 0)},
        )


class AgentRegistry:
    """Registry mapping agent names and event types to specialist agents."""

    def __init__(self) -> None:
        self._agents: dict[str, BaseAgent] = {}

    def register(self, agent: BaseAgent) -> None:
        self._agents[agent.capability.agent_name] = agent

    def get(self, agent_name: str) -> BaseAgent | None:
        return self._agents.get(agent_name)

    def list_agents(self) -> list[AgentCapability]:
        return [a.capability for a in self._agents.values()]

    def find_by_event_type(self, event_type: str) -> BaseAgent | None:
        et = event_type.strip().lower()
        for agent in self._agents.values():
            if et in agent.capability.supported_event_types:
                return agent
        return None


class AgentCapabilityRegistry:
    """Query interface for checking agent capabilities and delegation permissions."""

    def __init__(self, registry: AgentRegistry) -> None:
        self._registry = registry

    def get_capability(self, agent_name: str) -> AgentCapability | None:
        agent = self._registry.get(agent_name)
        return agent.capability if agent else None

    def can_delegate(self, from_agent: str, to_agent: str) -> bool:
        if from_agent == "coordinator":
            return self._registry.get(to_agent) is not None
        src = self._registry.get(from_agent)
        dst = self._registry.get(to_agent)
        if not src or not dst:
            return False
        return to_agent in src.capability.allowed_delegation_targets

    def supports_indicator(self, agent_name: str, indicator_type: str) -> bool:
        cap = self.get_capability(agent_name)
        if not cap:
            return False
        return indicator_type in cap.supported_indicator_types


def build_default_registry() -> AgentRegistry:
    reg = AgentRegistry()
    reg.register(EmailSpecialistAgent())
    reg.register(FileSpecialistAgent())
    reg.register(NetworkSpecialistAgent())
    reg.register(EndpointLogSpecialistAgent())
    return reg


DEFAULT_AGENT_REGISTRY = build_default_registry()
DEFAULT_CAPABILITY_REGISTRY = AgentCapabilityRegistry(DEFAULT_AGENT_REGISTRY)
