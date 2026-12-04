"""Email Security Agent — communication authenticity, SPF/DKIM/DMARC/ARC, and BEC analysis."""
from __future__ import annotations

import email
import re
import uuid
from datetime import datetime, timezone
from email import policy
from email.utils import parseaddr
from typing import Any

from app.schemas.finding import FindingSchema

URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
DOMAIN_REGEX = re.compile(r"https?://([^/:?#\s]+)", re.IGNORECASE)

BEC_PATTERNS = [
    ("urgent_payment", re.compile(r"\b(urgent|immediate|wire transfer|overdue invoice|bank details|iban|swift)\b", re.I)),
    ("credential_harvest", re.compile(r"\b(verify your account|password expir|mfa reset|login immediately|confirm credentials)\b", re.I)),
    ("executive_impersonation", re.compile(r"\b(ceo|cfo|managing director|confidential request|gift card)\b", re.I)),
]


def _extract_auth_result(auth_header: str, mechanism: str) -> str:
    match = re.search(rf"\b{mechanism}=(pass|fail|softfail|neutral|none|temperror|permerror)\b", auth_header, re.I)
    return match.group(1).capitalize() if match else "Not available"


def analyze_email(
    raw_eml: bytes | None = None,
    sender: str | None = None,
    recipient: str | None = None,
    subject: str | None = None,
    body: str | None = None,
    auth_results_header: str | None = None,
    organisation_id: str = "ORG-001",
    source_id: str = "SRC-EMAIL-UPLOAD",
) -> dict[str, Any]:
    """Analyze an .eml payload or structured email fields and return a Finding + metadata."""
    now = datetime.now(timezone.utc)
    attachments: list[str] = []
    reply_to = ""
    has_dkim_signature_header = False

    if raw_eml:
        msg = email.message_from_bytes(raw_eml, policy=policy.default)
        sender = str(msg.get("From", sender or ""))
        recipient = str(msg.get("To", recipient or ""))
        subject = str(msg.get("Subject", subject or "(No Subject)"))
        reply_to = str(msg.get("Reply-To", ""))
        has_dkim_signature_header = bool(msg.get("DKIM-Signature"))
        auth_results_header = str(msg.get("Authentication-Results", auth_results_header or ""))
        body_parts: list[str] = []
        if msg.is_multipart():
            for part in msg.walk():
                disp = str(part.get_content_disposition() or "")
                if disp == "attachment" and part.get_filename():
                    attachments.append(part.get_filename())
                elif part.get_content_type() in ("text/plain", "text/html") and disp != "attachment":
                    try:
                        body_parts.append(part.get_content())
                    except Exception:
                        pass
        else:
            try:
                body_parts.append(msg.get_content())
            except Exception:
                pass
        body = "\n".join(body_parts)

    sender = sender or "unknown@example.invalid"
    recipient = recipient or "employee@company.local"
    subject = subject or "(No Subject)"
    body = body or ""
    auth_header = auth_results_header or ""

    _, sender_addr = parseaddr(sender)
    _, recipient_addr = parseaddr(recipient)
    _, reply_addr = parseaddr(reply_to)
    sender_domain = sender_addr.split("@")[-1].lower() if "@" in sender_addr else ""
    reply_domain = reply_addr.split("@")[-1].lower() if "@" in reply_addr else ""

    spf = _extract_auth_result(auth_header, "spf")
    dkim = _extract_auth_result(auth_header, "dkim")
    dmarc = _extract_auth_result(auth_header, "dmarc")
    arc = _extract_auth_result(auth_header, "arc")

    combined_text = f"{subject}\n{body}"
    bec_hits = [name for name, pat in BEC_PATTERNS if pat.search(combined_text)]
    urls = list(dict.fromkeys(URL_REGEX.findall(combined_text)))
    domains = list(dict.fromkeys(m.group(1).lower() for u in urls for m in [DOMAIN_REGEX.search(u)] if m))

    indicators: list[str] = []
    if spf.lower() == "fail":
        indicators.append("SPF validation failed")
    if dkim.lower() == "fail":
        indicators.append("DKIM signature failed")
    if dmarc.lower() == "fail":
        indicators.append("DMARC policy failed")
    if reply_domain and sender_domain and reply_domain != sender_domain:
        indicators.append(f"Reply-To domain mismatch ({reply_domain} vs {sender_domain})")
    if bec_hits:
        indicators.append(f"BEC intent indicators detected: {', '.join(bec_hits)}")
    if urls:
        indicators.append(f"Extracted {len(urls)} embedded URL(s)")

    score = (
        (2 if dkim.lower() == "fail" else 0)
        + (2 if dmarc.lower() == "fail" else 0)
        + (1 if spf.lower() == "fail" else 0)
        + (2 if reply_domain and sender_domain and reply_domain != sender_domain else 0)
        + len(bec_hits)
    )
    if score >= 5:
        severity = "high"
    elif score >= 2:
        severity = "medium"
    elif indicators:
        severity = "low"
    else:
        severity = "informational"

    confidence = "high" if auth_header or raw_eml else "medium"
    finding_id = f"E-{uuid.uuid4().hex[:6].upper()}"
    evidence_id = f"EVID-{uuid.uuid4().hex[:6].upper()}"

    limitations = []
    if not auth_header:
        limitations.append("No Authentication-Results header provided; SPF/DKIM/DMARC reported status unavailable.")
    else:
        limitations.append(
            "SPF/DKIM/DMARC values are extracted from the upstream Authentication-Results header (reported, not independently cryptographically verified via live DNS)."
        )
    if not attachments:
        limitations.append("No email attachments extracted from message payload")

    reply_to_alignment = (
        "mismatch"
        if (reply_domain and sender_domain and reply_domain != sender_domain)
        else ("aligned" if reply_domain and sender_domain else "not_present")
    )
    reported_auth_results = {
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,
        "arc": arc,
        "source": "Authentication-Results header (reported by upstream MTA)",
    }
    independent_verification = {
        "reply_to_alignment": reply_to_alignment,
        "dkim_signature_header_present": has_dkim_signature_header,
        "spf_dns_verified": False,
        "dkim_crypto_verified": False,
        "dmarc_dns_verified": False,
        "note": "Live DNS/cryptographic DKIM verification is not performed in offline Level 2 mode.",
    }

    finding = FindingSchema(
        finding_id=finding_id,
        evidence_id=evidence_id,
        agent_name="email_security",
        organisation_id=organisation_id,
        source_id=source_id,
        finding_type="email_authentication_and_bec" if indicators else "email_inspected",
        severity=severity,
        confidence=confidence,
        confidence_method="header_auth_and_bec_rules",
        event_time=now,
        observed_at=now,
        title=f"Email analysis: {subject[:80]}",
        summary="; ".join(indicators) if indicators else "No immediate email authentication or BEC anomalies detected.",
        raw_excerpt=f"From: {sender_addr}\nTo: {recipient_addr}\nSubject: {subject}\nSPF={spf} DKIM={dkim} DMARC={dmarc} ARC={arc}",
        entities={
            "user": recipient_addr,
            "sender": sender_addr,
            "domain": domains[0] if domains else sender_domain,
            "urls": urls[:10],
            "attachments": attachments,
        },
        limitations=limitations,
        method="python_email_parser_spf_dkim_dmarc_bec",
    )

    return {
        "finding": finding,
        "email_details": {
            "sender": sender_addr,
            "recipient": recipient_addr,
            "subject": subject,
            "spf": spf,
            "dkim": dkim,
            "dmarc": dmarc,
            "arc": arc,
            "reported_auth_results": reported_auth_results,
            "independent_verification": independent_verification,
            "bec_indicators": len(bec_hits),
            "bec_matches": bec_hits,
            "urls": urls[:10],
            "attachments": attachments,
            "analysis_status": "Completed",
        },
    }
