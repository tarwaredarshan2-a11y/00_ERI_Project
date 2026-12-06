"""Owner-controlled read-only Gmail integration."""
from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import get_current_user, require_roles
from app.database.session import get_db
from app.integrations.gmail_oauth import (
    authorization_url,
    create_oauth_state,
    encrypt_token,
    exchange_code,
    poll_connected_gmail_accounts,
    revoke_account,
    save_authorized_account,
    serialize_account,
)
from app.models.db_models import (
    AuditEventRecord,
    GmailAccountRecord,
    GmailOAuthStateRecord,
    User,
)

router = APIRouter(prefix="/api/integrations/gmail", tags=["gmail"])
logger = logging.getLogger(__name__)


@router.get("/status")
def gmail_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, object]:
    accounts = (
        db.query(GmailAccountRecord)
        .filter(
            GmailAccountRecord.owner_user_id == current_user.id,
            GmailAccountRecord.organisation_id == current_user.organisation_id,
        )
        .order_by(GmailAccountRecord.created_at.desc())
        .all()
    )
    return {
        "configured": bool(
            settings.gmail_client_id
            and settings.gmail_client_secret
            and settings.gmail_token_encryption_key
        ),
        "redirect_uri": settings.gmail_redirect_uri,
        "poll_interval_seconds": settings.gmail_poll_interval_seconds,
        "accounts": [serialize_account(account) for account in accounts],
    }


@router.post("/oauth/start")
def start_gmail_oauth(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("platform_owner", "admin", "analyst")),
) -> dict[str, str]:
    state, state_hash = create_oauth_state()
    try:
        url = authorization_url(state)
        encrypt_token("configuration-check")
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    db.add(
        GmailOAuthStateRecord(
            state_hash=state_hash,
            owner_user_id=current_user.id,
            organisation_id=current_user.organisation_id,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        )
    )
    db.commit()
    return {"authorization_url": url}


@router.get("/oauth/callback")
def gmail_oauth_callback(
    code: str | None = Query(None),
    state: str | None = Query(None),
    error: str | None = Query(None),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    if error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Google authorization was not completed.")
    if not code or not state:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="OAuth code and state are required.")

    state_hash = hashlib.sha256(state.encode("utf-8")).hexdigest()
    state_row = (
        db.query(GmailOAuthStateRecord)
        .filter(GmailOAuthStateRecord.state_hash == state_hash)
        .first()
    )
    now = datetime.now(timezone.utc)
    if not state_row or state_row.used_at:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="OAuth state is invalid or already used.")
    expiry = state_row.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if expiry <= now:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="OAuth state expired; start again from ERI.")
    owner = db.query(User).filter(User.id == state_row.owner_user_id, User.is_active.is_(True)).first()
    if not owner or owner.role not in ("platform_owner", "admin", "analyst") or owner.organisation_id != state_row.organisation_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="The mailbox owner account is no longer active.")

    consumed = (
        db.query(GmailOAuthStateRecord)
        .filter(
            GmailOAuthStateRecord.state_hash == state_hash,
            GmailOAuthStateRecord.used_at.is_(None),
        )
        .update({GmailOAuthStateRecord.used_at: now}, synchronize_session=False)
    )
    if consumed != 1:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="OAuth state is invalid or already used.")
    db.commit()
    try:
        token_data = exchange_code(code)
        account = save_authorized_account(
            db,
            owner_user_id=owner.id,
            organisation_id=owner.organisation_id,
            token_data=token_data,
        )
    except (RuntimeError, httpx.RequestError, httpx.HTTPStatusError) as exc:
        logger.exception("Gmail OAuth completion failed for owner %s", owner.email)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    db.add(
        AuditEventRecord(
            audit_id=f"AUD-{hashlib.sha256(f'{account.account_id}{now.isoformat()}'.encode()).hexdigest()[:12].upper()}",
            organisation_id=owner.organisation_id,
            actor=owner.email,
            event_type="gmail_readonly_connected",
            details=f"Read-only Gmail mailbox {account.email} connected in the platform owner's isolated workspace.",
        )
    )
    db.commit()
    route_target = "/platform-owner" if owner.role == "platform_owner" else "/integrations"
    target = f"{settings.frontend_base_url.rstrip('/')}{route_target}?gmail=connected"
    return RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)


@router.post("/poll")
def poll_gmail_now(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("platform_owner", "admin", "analyst")),
) -> dict[str, object]:
    accounts = (
        db.query(GmailAccountRecord)
        .filter(
            GmailAccountRecord.owner_user_id == current_user.id,
            GmailAccountRecord.organisation_id == current_user.organisation_id,
            GmailAccountRecord.status == "connected",
        )
        .all()
    )
    return {
        "results": poll_connected_gmail_accounts(
            db,
            owner_user_id=current_user.id,
            organisation_id=current_user.organisation_id,
        ),
        "account_count": len(accounts),
    }


@router.post("/{account_id}/disconnect")
def disconnect_gmail(
    account_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("platform_owner", "admin", "analyst")),
) -> dict[str, str]:
    account = (
        db.query(GmailAccountRecord)
        .filter(
            GmailAccountRecord.account_id == account_id,
            GmailAccountRecord.owner_user_id == current_user.id,
            GmailAccountRecord.organisation_id == current_user.organisation_id,
        )
        .first()
    )
    if not account:
        raise HTTPException(status_code=404, detail="Gmail account not found.")
    try:
        revoke_account(db, account)
    except (RuntimeError, httpx.RequestError, httpx.HTTPStatusError) as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    return {"account_id": account.account_id, "status": account.status}
