"""File Security Agent — safe static inspection, hashing, magic-byte validation, and YARA-style rules."""
from __future__ import annotations

import hashlib
import io
import os
import re
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.schemas.finding import FindingSchema

URL_REGEX = re.compile(rb"https?://[^\s<>\"'\)\]\x00-\x1f]+", re.IGNORECASE)

MAGIC_SIGNATURES: list[tuple[bytes, str, set[str]]] = [
    (b"%PDF-", "application/pdf", {".pdf"}),
    (b"PK\x03\x04", "application/zip_or_ooxml", {".zip", ".docx", ".xlsx", ".pptx"}),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/ole_office", {".doc", ".xls", ".ppt"}),
    (b"MZ", "application/x-dosexec", {".exe", ".dll", ".scr"}),
    (b"\x7fELF", "application/x-elf", {".elf", ".bin", ""}),
    (b"\x89PNG\r\n\x1a\n", "image/png", {".png"}),
    (b"\xff\xd8\xff", "image/jpeg", {".jpg", ".jpeg"}),
]

YARA_RULES: list[tuple[str, str, re.Pattern[bytes]]] = [
    ("EICAR_Test_Signature", "critical", re.compile(rb"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE")),
    ("PDF_Embedded_JavaScript", "high", re.compile(rb"/(?:JavaScript|JS|OpenAction|Launch)\b")),
    ("Office_Macro_AutoExec", "high", re.compile(rb"\b(?:AutoOpen|Auto_Open|Document_Open|Workbook_Open)\b", re.I)),
    ("Suspicious_PowerShell_Payload", "high", re.compile(rb"\b(?:Invoke-Expression|IEX|-EncodedCommand|-enc\s+[A-Za-z0-9+/=]{16,})\b", re.I)),
    ("Credential_Form_Action", "medium", re.compile(rb"(?:password|passwd|login|signin).*https?://", re.I)),
]


def _detect_magic(data: bytes) -> tuple[str, set[str]]:
    for sig, mime, exts in MAGIC_SIGNATURES:
        if data.startswith(sig):
            return mime, exts
    if all(b == 9 or b == 10 or b == 13 or 32 <= b <= 126 for b in data[:512]):
        return "text/plain", {".txt", ".csv", ".log", ".json", ".eml", ".ps1", ".py", ".js", ".html"}
    return "application/octet-stream", set()


def analyze_file(
    filename: str,
    content: bytes,
    organisation_id: str = "ORG-001",
    source_id: str = "SRC-FILE-UPLOAD",
) -> dict[str, Any]:
    """Quarantine and statically inspect an uploaded file without executing it."""
    now = datetime.now(timezone.utc)
    max_bytes = settings.max_upload_size_mb * 1024 * 1024
    if len(content) > max_bytes:
        raise ValueError(f"File exceeds maximum allowed size of {settings.max_upload_size_mb} MB")

    safe_name = os.path.basename(filename).strip() or "uploaded_sample.bin"
    ext = Path(safe_name).suffix.lower()

    # Store safely in quarantine using server-generated UUID filename
    quarantine_name = f"{uuid.uuid4().hex}_{re.sub(r'[^A-Za-z0-9._-]', '_', safe_name)}"
    quarantine_path = settings.quarantine_dir / quarantine_name
    quarantine_path.write_bytes(content)

    sha256 = hashlib.sha256(content).hexdigest()
    detected_mime, expected_exts = _detect_magic(content)
    ext_mismatch = bool(expected_exts and ext and ext not in expected_exts)

    yara_matches: list[dict[str, str]] = []
    for rule_name, rule_sev, pattern in YARA_RULES:
        if pattern.search(content):
            yara_matches.append({"rule": rule_name, "severity": rule_sev})

    extracted_urls = list(
        dict.fromkeys(m.decode("utf-8", errors="ignore") for m in URL_REGEX.findall(content))
    )[:15]

    archive_entries: list[str] = []
    max_uncompressed_bytes = 50 * 1024 * 1024
    if detected_mime == "application/zip_or_ooxml" and ext == ".zip":
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                total_uncompressed = sum(info.file_size for info in zf.infolist())
                if total_uncompressed > max_uncompressed_bytes:
                    yara_matches.append({"rule": "Archive_Decompression_Limit_Exceeded", "severity": "high"})
                for info in zf.infolist()[:30]:
                    archive_entries.append(info.filename)
        except zipfile.BadZipFile:
            yara_matches.append({"rule": "Malformed_Zip_Archive", "severity": "high"})

    indicators: list[str] = []
    if ext_mismatch:
        indicators.append(f"Extension/magic-byte mismatch: {ext} vs {detected_mime}")
    if yara_matches:
        indicators.append(f"YARA rule hits: {', '.join(m['rule'] for m in yara_matches)}")
    if extracted_urls:
        indicators.append(f"Extracted {len(extracted_urls)} embedded URL(s)")
    if archive_entries:
        indicators.append(f"Archive contains {len(archive_entries)} entries")

    if any(m["severity"] == "critical" for m in yara_matches):
        severity = "critical"
    elif any(m["severity"] == "high" for m in yara_matches) or ext_mismatch:
        severity = "high"
    elif extracted_urls or yara_matches:
        severity = "medium"
    else:
        severity = "informational"

    finding_id = f"F-{uuid.uuid4().hex[:6].upper()}"
    evidence_id = f"EVID-{uuid.uuid4().hex[:6].upper()}"
    domains = list(
        dict.fromkeys(
            re.sub(r"^https?://([^/:?#]+).*$", r"\1", u, flags=re.I).lower() for u in extracted_urls
        )
    )

    finding = FindingSchema(
        finding_id=finding_id,
        evidence_id=evidence_id,
        agent_name="file_security",
        organisation_id=organisation_id,
        source_id=source_id,
        finding_type="suspicious_file_structure" if indicators else "file_inspected",
        severity=severity,
        confidence="high" if (yara_matches or ext_mismatch) else "medium",
        confidence_method="static_magic_yara_url_extraction",
        event_time=now,
        observed_at=now,
        title=f"File inspection: {safe_name}",
        summary="; ".join(indicators) if indicators else "Static inspection completed with no suspicious indicators.",
        raw_excerpt=f"Filename: {safe_name}\nSHA-256: {sha256}\nMIME: {detected_mime}\nSize: {len(content)} bytes",
        entities={
            "file": safe_name,
            "file_hash": sha256,
            "domain": domains[0] if domains else None,
            "urls": extracted_urls,
        },
        limitations=[
            "Static analysis only; dynamic sandbox execution not performed",
            "ClamAV daemon not connected in local mode; using curated YARA pattern set",
        ],
        method="sha256_magic_yara_static_parser",
        hash_ref=sha256,
    )

    return {
        "finding": finding,
        "file_details": {
            "filename": safe_name,
            "size_bytes": len(content),
            "sha256": sha256,
            "detected_mime": detected_mime,
            "extension_mismatch": ext_mismatch,
            "yara_matches": yara_matches,
            "extracted_urls": extracted_urls,
            "archive_entries": archive_entries,
            "quarantine_ref": quarantine_name,
        },
    }
