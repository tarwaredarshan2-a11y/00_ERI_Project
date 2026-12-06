"""Email Security Agent — Three-Pillar (Perception -> Decision -> Action) 4-Module Weighted Phishing & BEC Analyzer."""
from __future__ import annotations

import email
import hashlib
import re
import uuid
from datetime import datetime, timezone
from email import policy
from email.utils import parseaddr
from typing import Any
from urllib.parse import urlparse

from app.schemas.finding import FindingSchema

EMAIL_VALID_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
DOMAIN_REGEX = re.compile(r"https?://([^/:?#\s]+)", re.IGNORECASE)
IPV4_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

SUSPICIOUS_KEYWORDS = {
    "login", "verify", "verification", "security", "account", "support", "secure", "update", "confirm"
}
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly"}
EXECUTABLE_EXTS = {".exe", ".scr", ".bat", ".cmd", ".msi", ".vbs", ".js", ".ps1", ".hta"}
MACRO_EXTS = {".docm", ".xlsm", ".pptm"}
ARCHIVE_EXTS = {".zip", ".rar", ".7z"}

CONTENT_CATEGORIES: list[tuple[str, int, re.Pattern[str]]] = [
    ("credential_request", 30, re.compile(r"\b(password|passcode|otp|pin|cvv|credentials|login immediately)\b", re.I)),
    ("urgency", 20, re.compile(r"\b(urgent|immediate|immediately|act now|24 hours|expires today|asap)\b", re.I)),
    ("threat", 20, re.compile(r"\b(suspend|suspended|terminated|legal action|unauthorized|locked)\b", re.I)),
    ("financial_request", 20, re.compile(r"\b(wire transfer|overdue invoice|bank details|iban|swift|payment|refund|gift card)\b", re.I)),
    ("verification_request", 15, re.compile(r"\b(verify your account|confirm your|validate|mfa reset|click below)\b", re.I)),
]


def _extract_auth_result(auth_header: str, mechanism: str) -> str:
    match = re.search(rf"\b{mechanism}=(pass|fail|softfail|neutral|none|temperror|permerror)\b", auth_header, re.I)
    return match.group(1).capitalize() if match else "Not available"


def _analyze_sender(sender_addr: str, sender_domain: str, reply_domain: str) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []
    if not sender_addr or not EMAIL_VALID_RE.match(sender_addr):
        score += 30
        reasons.append("Invalid or missing sender email format (+30)")
    if sender_domain:
        if any(kw in sender_domain for kw in SUSPICIOUS_KEYWORDS):
            score += 25
            reasons.append(f"Suspicious keyword in sender domain '{sender_domain}' (+25)")
        if sender_domain.count("-") >= 2:
            score += 15
            reasons.append(f"Multiple hyphens in sender domain '{sender_domain}' (+15)")
        if len(sender_domain) > 30:
            score += 10
            reasons.append(f"Abnormally long sender domain '{sender_domain}' (+10)")
    if reply_domain and sender_domain and reply_domain != sender_domain:
        score += 20
        reasons.append(f"Reply-To domain mismatch ({reply_domain} vs {sender_domain}) (+20)")
    return min(100, score), reasons


def _analyze_urls(urls: list[str]) -> tuple[int, list[str], int]:
    max_score = 0
    reasons: list[str] = []
    http_count = 0
    for u in urls:
        s = 0
        parsed = urlparse(u)
        host = (parsed.hostname or "").lower()
        if parsed.scheme.lower() == "http":
            s += 15
            http_count += 1
            reasons.append(f"Unencrypted HTTP URL: {u} (+15)")
        if any(kw in u.lower() for kw in SUSPICIOUS_KEYWORDS):
            s += 15
            reasons.append(f"Suspicious phishing keyword in URL '{u}' (+15)")
        if host.count("-") >= 2:
            s += 15
            reasons.append(f"Multiple hyphens in URL host '{host}' (+15)")
        if IPV4_HOST_RE.match(host):
            s += 25
            reasons.append(f"IPv4 address used in URL host '{host}' (+25)")
        if host in URL_SHORTENERS:
            s += 20
            reasons.append(f"Recognised URL shortener '{host}' (+20)")
        if "@" in u:
            s += 20
            reasons.append(f"Embedded '@' credential-obfuscation in URL '{u}' (+20)")
        max_score = max(max_score, min(100, s))
    return max_score, list(dict.fromkeys(reasons)), http_count


def _analyze_content(subject: str, body: str) -> tuple[int, list[str], list[str]]:
    text = f"{subject}\n{body}"
    score = 0
    hits: list[str] = []
    reasons: list[str] = []
    for name, weight, pat in CONTENT_CATEGORIES:
        if pat.search(text):
            score += weight
            hits.append(name)
            reasons.append(f"Content indicator '{name}' detected (+{weight})")
    return min(100, score), hits, reasons


def _analyze_attachments(attachments: list[str]) -> tuple[int, list[str], int]:
    max_score = 0
    reasons: list[str] = []
    dangerous_count = 0
    for name in attachments:
        lower = name.lower().strip()
        s = 0
        if any(lower.endswith(ext) for ext in EXECUTABLE_EXTS):
            s += 60
            dangerous_count += 1
            reasons.append(f"Executable attachment '{name}' (+60)")
        elif any(lower.endswith(ext) for ext in MACRO_EXTS):
            s += 40
            dangerous_count += 1
            reasons.append(f"Macro-enabled Office attachment '{name}' (+40)")
        elif any(lower.endswith(ext) for ext in ARCHIVE_EXTS):
            s += 20
            reasons.append(f"Compressed archive attachment '{name}' (+20)")
        if lower.count(".") >= 2:
            s += 30
            reasons.append(f"Multiple filename extensions in '{name}' (+30)")
        if any(kw in lower for kw in ("invoice", "payment", "urgent", "statement", "password")):
            s += 10
            reasons.append(f"Suspicious attachment keyword in '{name}' (+10)")
        max_score = max(max_score, min(100, s))
    return max_score, reasons, dangerous_count


def analyze_email(
    raw_eml: bytes | None = None,
    sender: str | None = None,
    recipient: str | None = None,
    subject: str | None = None,
    body: str | None = None,
    auth_results_header: str | None = None,
    organisation_id: str | None = None,
    source_id: str = "SRC-EMAIL-UPLOAD",
) -> dict[str, Any]:
    """Perception -> Decision -> Action pipeline with 4-module weighted scoring."""
    if not organisation_id:
        raise ValueError("organisation_id is required for email analysis")
    now = datetime.now(timezone.utc)
    attachments: list[str] = []
    attachment_payloads: list[dict[str, Any]] = []
    reply_to = ""
    has_dkim_signature_header = False

    # Pillar 1: Perception (Email Parser)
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
                    fname = part.get_filename()
                    attachments.append(fname)
                    raw_att = part.get_payload(decode=True)
                    if isinstance(raw_att, (bytes, bytearray)) and len(attachment_payloads) < 5:
                        attachment_payloads.append({"filename": fname, "content": bytes(raw_att)})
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

    urls = list(dict.fromkeys(URL_REGEX.findall(f"{subject}\n{body}")))
    domains = list(dict.fromkeys(m.group(1).lower() for u in urls for m in [DOMAIN_REGEX.search(u)] if m))

    # 4 Specialist Sub-Modules
    s_score, s_reasons = _analyze_sender(sender_addr, sender_domain, reply_domain)
    u_score, u_reasons, http_count = _analyze_urls(urls)
    c_score, bec_hits, c_reasons = _analyze_content(subject, body)
    a_score, a_reasons, dangerous_att_count = _analyze_attachments(attachments)

    # Pillar 2: Decision Agent (Weighted Risk Formula + Critical Indicators)
    auth_reasons: list[str] = []
    auth_fail_count = 0
    auth_sender_penalty = 0
    if spf.lower() == "fail":
        auth_reasons.append("Reported SPF validation failed")
        auth_fail_count += 1
        auth_sender_penalty += 15
    if dkim.lower() == "fail":
        auth_reasons.append("Reported DKIM signature failed")
        auth_fail_count += 1
        auth_sender_penalty += 25
    if dmarc.lower() == "fail":
        auth_reasons.append("Reported DMARC policy failed")
        auth_fail_count += 1
        auth_sender_penalty += 25

    s_score = min(100, s_score + auth_sender_penalty)
    base_score = 0.20 * s_score + 0.25 * u_score + 0.35 * c_score + 0.20 * a_score
    critical_count = (
        (1 if "credential_request" in bec_hits else 0)
        + (1 if "threat" in bec_hits else 0)
        + (1 if "verification_request" in bec_hits else 0)
        + http_count
        + dangerous_att_count * 2
        + auth_fail_count
    )
    bonus = 0 if critical_count == 0 else (5 if critical_count == 1 else (15 if critical_count == 2 else 25))
    risk_score = min(100, round(base_score) + bonus)
    # Prevent dilution of dangerous executable attachments (Section 9.4 safeguard)
    if a_score >= 60 and risk_score < 65:
        risk_score = 65

    if risk_score >= 75:
        severity, classification, recommended_action = "critical", "PHISHING", "QUARANTINE"
    elif risk_score >= 50:
        severity, classification, recommended_action = "high", "LIKELY PHISHING", "QUARANTINE"
    elif risk_score >= 25:
        severity, classification, recommended_action = "medium", "SUSPICIOUS", "WARN"
    elif s_reasons or u_reasons or c_reasons or a_reasons or auth_reasons:
        severity, classification, recommended_action = "low", "LOW RISK", "ALLOW"
    else:
        severity, classification, recommended_action = "informational", "LIKELY SAFE", "ALLOW"

    all_reasons = auth_reasons + s_reasons + u_reasons + c_reasons + a_reasons
    confidence = "high" if len(all_reasons) >= 5 or bool(auth_header) else ("medium" if len(all_reasons) >= 3 else "low")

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
        finding_type="email_authentication_and_bec" if all_reasons else "email_inspected",
        severity=severity,
        confidence=confidence,
        confidence_method="four_module_weighted_evidence_count",
        event_time=now,
        observed_at=now,
        title=f"Email analysis: {subject[:80]}",
        summary="; ".join(all_reasons[:6]) if all_reasons else "No immediate email authentication or phishing indicators detected.",
        raw_excerpt=f"From: {sender_addr}\nTo: {recipient_addr}\nSubject: {subject}\nScore={risk_score}/100 ({classification}) SPF={spf} DKIM={dkim} DMARC={dmarc}",
        entities={
            "user": recipient_addr,
            "sender": sender_addr,
            "domain": domains[0] if domains else sender_domain,
            "urls": urls[:10],
            "attachments": attachments,
        },
        limitations=limitations,
        method="perception_decision_action_4module_weighted",
        hash_ref=hashlib.sha256(raw_eml).hexdigest() if raw_eml else None,
    )

    return {
        "finding": finding,
        "attachment_payloads": attachment_payloads,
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
            "risk_score": risk_score,
            "classification": classification,
            "recommended_action": recommended_action,
            "component_scores": {
                "sender": s_score,
                "url": u_score,
                "content": c_score,
                "attachment": a_score,
            },
            "critical_indicators": critical_count,
            "bec_indicators": len(bec_hits),
            "bec_matches": bec_hits,
            "urls": urls[:10],
            "attachments": attachments,
            "analysis_status": "Completed",
        },
    }
