"""Read-only Gmail OAuth, encrypted token storage, and incremental message polling."""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlencode

import httpx
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.db_models import CollectorHealthRecord, GmailAccountRecord, GmailMessageRecord, GmailOAuthStateRecord

logger = logging.getLogger(__name__)
GOOGLE_AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_API = "https://gmail.googleapis.com/gmail/v1/users/me"
GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"


def _cipher() -> Fernet:
    if not settings.gmail_token_encryption_key:
        raise RuntimeError("GMAIL_TOKEN_ENCRYPTION_KEY is not configured.")
    try:
        return Fernet(settings.gmail_token_encryption_key.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise RuntimeError("GMAIL_TOKEN_ENCRYPTION_KEY must be a valid Fernet key.") from exc


def encrypt_token(token: str) -> str:
    return _cipher().encrypt(token.encode("utf-8")).decode("ascii")


def decrypt_token(ciphertext: str) -> str:
    try:
        return _cipher().decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeEncodeError, UnicodeDecodeError) as exc:
        raise RuntimeError("Stored Gmail token cannot be decrypted; check the configured encryption key.") from exc


def create_oauth_state() -> tuple[str, str]:
    state = secrets.token_urlsafe(32)
    return state, hashlib.sha256(state.encode("utf-8")).hexdigest()


def authorization_url(state: str) -> str:
    if not settings.gmail_client_id or not settings.gmail_client_secret:
        raise RuntimeError("GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are required for Gmail OAuth.")
    return GOOGLE_AUTHORIZE_URL + "?" + urlencode(
        {
            "client_id": settings.gmail_client_id,
            "redirect_uri": settings.gmail_redirect_uri,
            "response_type": "code",
            "scope": GMAIL_SCOPE,
            "access_type": "offline",
            "include_granted_scopes": "true",
            "prompt": "consent",
            "state": state,
        }
    )


def _post_token(data: dict[str, str]) -> dict[str, Any]:
    response = _request_with_retry("POST", GOOGLE_TOKEN_URL, data=data)
    result = response.json()
    if not isinstance(result, dict) or not result.get("access_token"):
        raise RuntimeError("Google OAuth response did not contain an access token.")
    return result


def _request_with_retry(method: str, url: str, **kwargs: Any) -> httpx.Response:
    for attempt in range(3):
        try:
            response = httpx.request(method, url, timeout=15.0, **kwargs)
            response.raise_for_status()
            return response
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 400 and "invalid_grant" in exc.response.text:
                raise RuntimeError("Google rejected the refresh token. Reconnect the mailbox.") from exc
            if exc.response.status_code < 500 and exc.response.status_code != 429:
                raise
            if attempt == 2:
                raise
        except httpx.RequestError:
            if attempt == 2:
                raise
        time.sleep(0.5 * (2**attempt))
    raise RuntimeError("Google request retry loop exited unexpectedly.")


def exchange_code(code: str) -> dict[str, Any]:
    if not settings.gmail_client_id or not settings.gmail_client_secret:
        raise RuntimeError("Google OAuth credentials are not configured.")
    return _post_token(
        {
            "code": code,
            "client_id": settings.gmail_client_id,
            "client_secret": settings.gmail_client_secret,
            "redirect_uri": settings.gmail_redirect_uri,
            "grant_type": "authorization_code",
        }
    )


def _gmail_get(path: str, access_token: str, params: dict[str, str] | None = None) -> dict[str, Any]:
    try:
        response = _request_with_retry(
            "GET",
            f"{GMAIL_API}/{path}",
            headers={"Authorization": f"Bearer {access_token}"},
            params=params,
        )
    except httpx.HTTPStatusError:
        raise
    except httpx.RequestError as exc:
        raise RuntimeError("Gmail API request failed due to a network error.") from exc
    payload = response.json()
    if not isinstance(payload, dict):
        raise RuntimeError("Gmail API returned an invalid response.")
    return payload


def _access_token(account: GmailAccountRecord, db: Session) -> str:
    now = datetime.now(timezone.utc)
    expiry = account.token_expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if expiry > now + timedelta(seconds=60):
        return decrypt_token(account.access_token_ciphertext)

    refresh_token = decrypt_token(account.refresh_token_ciphertext)
    refreshed = _post_token(
        {
            "client_id": settings.gmail_client_id,
            "client_secret": settings.gmail_client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }
    )
    account.access_token_ciphertext = encrypt_token(str(refreshed["access_token"]))
    if refreshed.get("refresh_token"):
        account.refresh_token_ciphertext = encrypt_token(str(refreshed["refresh_token"]))
    account.token_expires_at = now + timedelta(seconds=int(refreshed.get("expires_in", 3600)))
    account.updated_at = now
    db.commit()
    return str(refreshed["access_token"])


def save_authorized_account(
    db: Session,
    owner_user_id: int,
    organisation_id: str,
    token_data: dict[str, Any],
) -> GmailAccountRecord:
    refresh_token = token_data.get("refresh_token")
    if not refresh_token:
        raise RuntimeError("Google did not return a refresh token. Revoke ERI access in Google and reconnect with consent.")
    access_token = str(token_data["access_token"])
    granted_scopes = str(token_data.get("scope", ""))
    if GMAIL_SCOPE not in granted_scopes.split():
        raise RuntimeError("Google did not grant the required Gmail read-only scope.")
    profile = _gmail_get("profile", access_token)
    email = str(profile.get("emailAddress", "")).strip().lower()
    history_id = str(profile.get("historyId", ""))
    if not email or not history_id:
        raise RuntimeError("Gmail profile response is missing the mailbox address or history cursor.")

    row = (
        db.query(GmailAccountRecord)
        .filter(
            GmailAccountRecord.organisation_id == organisation_id,
            GmailAccountRecord.email == email,
        )
        .first()
    )
    now = datetime.now(timezone.utc)
    if row is None:
        row = GmailAccountRecord(
            account_id=f"GMAIL-{uuid.uuid4().hex[:12].upper()}",
            organisation_id=organisation_id,
            owner_user_id=owner_user_id,
            email=email,
            access_token_ciphertext=encrypt_token(access_token),
            refresh_token_ciphertext=encrypt_token(str(refresh_token)),
            token_expires_at=now + timedelta(seconds=int(token_data.get("expires_in", 3600))),
            history_id=history_id,
            scopes_json=json.dumps([GMAIL_SCOPE]),
            status="connected",
            last_error="",
        )
        db.add(row)
    else:
        row.owner_user_id = owner_user_id
        row.access_token_ciphertext = encrypt_token(access_token)
        row.refresh_token_ciphertext = encrypt_token(str(refresh_token))
        row.token_expires_at = now + timedelta(seconds=int(token_data.get("expires_in", 3600)))
        row.history_id = history_id
        row.scopes_json = json.dumps([GMAIL_SCOPE])
        row.status = "connected"
        row.last_error = ""
        row.updated_at = now
    db.commit()
    db.refresh(row)
    return row


def serialize_account(account: GmailAccountRecord) -> dict[str, Any]:
    return {
        "account_id": account.account_id,
        "email": account.email,
        "status": account.status,
        "last_polled_at": account.last_polled_at,
        "last_error": account.last_error,
        "permission_status": "gmail_readonly_granted" if account.status == "connected" else "not_connected",
        "scopes": [GMAIL_SCOPE],
        "last_message_id": account.last_message_id,
        "messages_processed_total": account.messages_processed_total,
        "created_at": account.created_at,
    }


def _update_gmail_collector_health(
    db: Session,
    organisation_id: str,
    health_state: str,
    last_error: str = "",
    events_delta: int = 0,
    authenticated: bool = True,
) -> None:
    now = datetime.now(timezone.utc)
    cid = f"{organisation_id}:gmail_oauth_poller"
    row = db.query(CollectorHealthRecord).filter(CollectorHealthRecord.collector_id == cid).first()
    if row is None:
        row = CollectorHealthRecord(
            collector_id=cid,
            organisation_id=organisation_id,
            name="Gmail OAuth Live Poller (Read-Only)",
            configured=True,
            authenticated=authenticated,
            running=authenticated,
            health_state=health_state,
            permission_status="gmail_readonly_granted" if authenticated else "reauth_required",
            last_heartbeat=now,
            last_success=now if not last_error and health_state in ("connected_collecting", "connected_no_new_events") else None,
            last_error=last_error,
            events_collected_total=max(0, events_delta),
            capabilities_json=json.dumps(["gmail_readonly_api", "history_cursor_sync", "attachment_extraction"]),
        )
        db.add(row)
    else:
        row.configured = True
        row.authenticated = authenticated
        row.running = authenticated
        row.health_state = health_state
        row.permission_status = "gmail_readonly_granted" if authenticated else "reauth_required"
        row.last_heartbeat = now
        if not last_error and health_state in ("connected_collecting", "connected_no_new_events"):
            row.last_success = now
        row.last_error = last_error
        row.events_collected_total = (row.events_collected_total or 0) + max(0, events_delta)


def poll_gmail_account(db: Session, account: GmailAccountRecord) -> dict[str, Any]:
    """Consume only messages added after the persisted Gmail history cursor."""
    from app.coordinator.orchestrator import orchestrate_email_investigation

    if account.status != "connected":
        return {"account_id": account.account_id, "status": account.status, "processed_count": 0}
    access_token = _access_token(account, db)
    cursor = account.history_id
    page_token: str | None = None
    message_ids: list[str] = []
    latest_history_id = cursor
    try:
        while True:
            params = {"startHistoryId": cursor, "historyTypes": "messageAdded"}
            if page_token:
                params["pageToken"] = page_token
            payload = _gmail_get("history", access_token, params)
            latest_history_id = str(payload.get("historyId", latest_history_id))
            for history in payload.get("history", []):
                for entry in history.get("messagesAdded", []):
                    message = entry.get("message", {})
                    if message.get("id"):
                        message_ids.append(str(message["id"]))
            page_token = payload.get("nextPageToken")
            if not page_token:
                break
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            account.status = "reconnect_required"
            account.last_error = "Gmail history cursor expired. Reconnect to establish a new cursor."
            account.updated_at = datetime.now(timezone.utc)
            db.commit()
            return {"account_id": account.account_id, "status": account.status, "error": account.last_error}
        raise RuntimeError(f"Gmail history request failed with HTTP {exc.response.status_code}.") from exc

    processed_count = 0
    failures: list[str] = []
    unique_message_ids = list(dict.fromkeys(message_ids))
    pending_ids = []
    for provider_id in unique_message_ids:
        existing = (
            db.query(GmailMessageRecord)
            .filter(
                GmailMessageRecord.account_id == account.account_id,
                GmailMessageRecord.provider_message_id == provider_id,
            )
            .first()
        )
        if existing and existing.status in ("processed", "duplicate"):
            continue
        pending_ids.append(provider_id)
    batch_limit = max(1, settings.gmail_max_messages_per_poll)
    to_process = pending_ids[:batch_limit]

    for provider_id in to_process:
        record = (
            db.query(GmailMessageRecord)
            .filter(
                GmailMessageRecord.account_id == account.account_id,
                GmailMessageRecord.provider_message_id == provider_id,
            )
            .first()
        )
        if record is None:
            record = GmailMessageRecord(
                id=f"GM-{uuid.uuid4().hex[:12].upper()}",
                account_id=account.account_id,
                organisation_id=account.organisation_id,
                provider_message_id=provider_id,
                status="processing",
            )
            db.add(record)
        else:
            record.status = "processing"
            record.error_message = ""
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            continue
        try:
            message = _gmail_get(f"messages/{provider_id}", access_token, {"format": "raw"})
            raw_value = message.get("raw")
            if not raw_value:
                raise RuntimeError("Gmail message response did not include raw MIME content.")
            raw_eml = base64.urlsafe_b64decode(str(raw_value) + "=" * (-len(str(raw_value)) % 4))
            content_hash = hashlib.sha256(raw_eml).hexdigest()
            record.content_hash = content_hash
            existing_evidence = (
                db.query(GmailMessageRecord)
                .filter(
                    GmailMessageRecord.account_id == account.account_id,
                    GmailMessageRecord.content_hash == content_hash,
                    GmailMessageRecord.provider_message_id != provider_id,
                    GmailMessageRecord.status == "processed",
                )
                .first()
            )
            if existing_evidence:
                record.status = "duplicate"
                record.finding_id = existing_evidence.finding_id
                db.commit()
                continue
            result = orchestrate_email_investigation(
                db=db,
                organisation_id=account.organisation_id,
                raw_eml=raw_eml,
                source_id=f"SRC-GMAIL-{account.account_id}",
                source_type="gmail_readonly_api",
                data_origin="LIVE",
            )
            record.finding_id = (result.get("primary_finding") or {}).get("finding_id")
            record.status = "processed"
            record.processed_at = datetime.now(timezone.utc)
            account.last_message_id = provider_id
            account.messages_processed_total += 1
            processed_count += 1
        except Exception as exc:
            logger.exception("Gmail message %s from account %s could not be processed", provider_id, account.account_id)
            record.status = "failed"
            record.error_message = str(exc)[:1000]
            failures.append(provider_id)
        db.commit()

    if len(pending_ids) <= batch_limit and not failures:
        account.history_id = latest_history_id
    account.last_polled_at = datetime.now(timezone.utc)
    pending_count = max(0, len(pending_ids) - batch_limit)
    account.last_error = f"{pending_count} new message(s) remain for the next polling cycle." if pending_count else (
        f"{len(failures)} message(s) failed processing; see message records." if failures else ""
    )
    account.updated_at = account.last_polled_at
    _update_gmail_collector_health(
        db,
        organisation_id=account.organisation_id,
        health_state="collection_error" if failures else ("connected_collecting" if processed_count else "connected_no_new_events"),
        last_error=account.last_error,
        events_delta=processed_count,
        authenticated=True,
    )
    db.commit()
    return {
        "account_id": account.account_id,
        "status": "partial_error" if failures else "ok",
        "processed_count": processed_count,
        "failed_count": len(failures),
        "remaining_count": pending_count,
    }


def poll_connected_gmail_accounts(
    db: Session,
    owner_user_id: int | None = None,
    organisation_id: str | None = None,
) -> list[dict[str, Any]]:
    query = db.query(GmailAccountRecord).filter(GmailAccountRecord.status == "connected")
    if owner_user_id is not None:
        query = query.filter(GmailAccountRecord.owner_user_id == owner_user_id)
    if organisation_id is not None:
        query = query.filter(GmailAccountRecord.organisation_id == organisation_id)
    accounts = query.all()
    results: list[dict[str, Any]] = []
    for account in accounts:
        try:
            results.append(poll_gmail_account(db, account))
        except Exception as exc:
            logger.exception("Gmail poll failed for account %s", account.account_id)
            account.last_polled_at = datetime.now(timezone.utc)
            account.last_error = str(exc)[:1000]
            if "refresh token" in account.last_error.lower():
                account.status = "reauth_required"
            account.updated_at = account.last_polled_at
            _update_gmail_collector_health(
                db,
                organisation_id=account.organisation_id,
                health_state="configured_not_authenticated" if account.status == "reauth_required" else "source_unavailable",
                last_error=account.last_error,
                authenticated=account.status != "reauth_required",
            )
            db.commit()
            results.append(
                {
                    "account_id": account.account_id,
                    "status": "error",
                    "error": account.last_error,
                }
            )
    return results


def revoke_account(db: Session, account: GmailAccountRecord) -> None:
    refresh_token = decrypt_token(account.refresh_token_ciphertext)
    try:
        response = httpx.post(
            "https://oauth2.googleapis.com/revoke",
            params={"token": refresh_token},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=15.0,
        )
        response.raise_for_status()
    except (httpx.RequestError, httpx.HTTPStatusError) as exc:
        raise RuntimeError("Google could not revoke the Gmail authorization.") from exc
    account.status = "disconnected"
    account.access_token_ciphertext = ""
    account.refresh_token_ciphertext = ""
    account.last_error = ""
    account.updated_at = datetime.now(timezone.utc)
    db.commit()
