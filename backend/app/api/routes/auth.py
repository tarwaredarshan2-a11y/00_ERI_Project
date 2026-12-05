"""Authentication, email OTP verification, admin invites, and access-request routes."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import smtplib
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import create_access_token, get_current_user, hash_password, verify_password
from app.database.session import get_db
from app.models.db_models import AccessRequest, AllowedEmailInvite, EmailOtpRecord, Organisation, User
from app.schemas.auth import (
    AccessDecisionRequest,
    AccessRequestCreate,
    AccessRequestOut,
    InviteCreateRequest,
    InviteOut,
    LoginRequest,
    OrganisationPublicOut,
    OtpVerifyRequest,
    OtpVerifyResponse,
    TokenResponse,
    UserAccessUpdateRequest,
    UserOut,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _hash_otp(otp: str) -> str:
    return hashlib.sha256(otp.encode("utf-8")).hexdigest()


def _send_otp_email(recipient: str, otp_code: str) -> str:
    """Send 6-digit OTP via configured SMTP, or return honest local_dev_preview mode if unconfigured."""
    if not (settings.smtp_host and settings.smtp_user and settings.smtp_password):
        return "local_dev_preview"
    msg = EmailMessage()
    msg["Subject"] = "ERI Workspace — Email Verification Code"
    msg["From"] = settings.smtp_from or settings.smtp_user
    msg["To"] = recipient
    msg.set_content(
        f"Your ERI verification code is: {otp_code}\n\n"
        "This code expires in 10 minutes. After verification, your organisation administrator "
        "will review your access request."
    )
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as server:
            server.starttls()
            server.login(settings.smtp_user, settings.smtp_password)
            server.send_message(msg)
        return "smtp"
    except Exception:
        return "local_dev_preview"


def _to_request_out(
    r: AccessRequest,
    email_verified: bool = False,
    delivery_mode: str = "local_dev_preview",
    dev_otp_preview: str | None = None,
) -> AccessRequestOut:
    return AccessRequestOut(
        id=r.id,
        email=r.email,
        full_name=r.full_name,
        request_type=r.request_type,
        organisation_id=r.organisation_id,
        requested_org_name=r.requested_org_name,
        requested_org_domain=r.requested_org_domain,
        department=r.department,
        justification=r.justification,
        status=r.status,
        email_verified=email_verified,
        delivery_mode=delivery_mode,
        dev_otp_preview=dev_otp_preview,
        reviewed_by=r.reviewed_by,
        created_at=r.created_at,
        reviewed_at=r.reviewed_at,
    )


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    email_norm = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email_norm).first()
    if not user:
        pending_req = (
            db.query(AccessRequest)
            .filter(AccessRequest.email == email_norm)
            .order_by(AccessRequest.created_at.desc())
            .first()
        )
        if pending_req and pending_req.status == "pending":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Your access request is pending administrator approval.",
            )
        if pending_req and pending_req.status == "rejected":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Your access request was rejected by an administrator.",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )
    if not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account disabled")

    token = create_access_token(user.email, user.role, user.organisation_id)
    return TokenResponse(
        access_token=token,
        user=UserOut(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=user.role,
            organisation_id=user.organisation_id,
        ),
    )


@router.get("/me", response_model=UserOut)
def me(current_user: User = Depends(get_current_user)) -> UserOut:
    return UserOut(
        id=current_user.id,
        email=current_user.email,
        full_name=current_user.full_name,
        role=current_user.role,
        organisation_id=current_user.organisation_id,
    )


@router.get("/organisations", response_model=list[OrganisationPublicOut])
def list_public_organisations(db: Session = Depends(get_db)) -> list[OrganisationPublicOut]:
    orgs = db.query(Organisation).order_by(Organisation.name.asc()).all()
    return [OrganisationPublicOut(id=o.id, name=o.name, domain=o.domain) for o in orgs]


@router.post("/request-access", response_model=AccessRequestOut, status_code=status.HTTP_201_CREATED)
def request_access(payload: AccessRequestCreate, db: Session = Depends(get_db)) -> AccessRequestOut:
    existing_user = db.query(User).filter(User.email == payload.email).first()
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    existing_pending = (
        db.query(AccessRequest)
        .filter(AccessRequest.email == payload.email, AccessRequest.status == "pending")
        .first()
    )
    if existing_pending:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An access request for this email is already pending approval.",
        )

    if payload.request_type == "join_org":
        if not payload.organisation_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Please select an organisation to join.",
            )
        org = db.query(Organisation).filter(Organisation.id == payload.organisation_id).first()
        if not org:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organisation not found.")
    else:
        if not payload.requested_org_name or not payload.requested_org_name.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Organisation name is required when creating a new organisation.",
            )
        if not payload.requested_org_domain or not payload.requested_org_domain.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Organisation domain is required when creating a new organisation.",
            )

    req = AccessRequest(
        id=f"REQ-{uuid.uuid4().hex[:6].upper()}",
        email=payload.email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        request_type=payload.request_type,
        organisation_id=payload.organisation_id if payload.request_type == "join_org" else None,
        requested_org_name=payload.requested_org_name.strip() if payload.requested_org_name else None,
        requested_org_domain=payload.requested_org_domain.strip().lower() if payload.requested_org_domain else None,
        department=payload.department.strip() or "Security Operations",
        justification=payload.justification.strip(),
        status="pending",
    )
    db.add(req)
    otp_code = f"{secrets.randbelow(900000) + 100000}"
    delivery_mode = _send_otp_email(req.email, otp_code)
    db.add(
        EmailOtpRecord(
            id=f"OTP-{uuid.uuid4().hex[:6].upper()}",
            request_id=req.id,
            email=req.email,
            otp_hash=_hash_otp(otp_code),
            verified=False,
            delivery_mode=delivery_mode,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        )
    )
    db.commit()
    db.refresh(req)
    preview = otp_code if (delivery_mode == "local_dev_preview" and settings.app_env == "development") else None
    return _to_request_out(req, email_verified=False, delivery_mode=delivery_mode, dev_otp_preview=preview)


@router.post("/verify-otp", response_model=OtpVerifyResponse)
def verify_email_otp(payload: OtpVerifyRequest, db: Session = Depends(get_db)) -> OtpVerifyResponse:
    req = db.query(AccessRequest).filter(AccessRequest.id == payload.request_id).first()
    if not req:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Access request not found")

    otp_rec = (
        db.query(EmailOtpRecord)
        .filter(EmailOtpRecord.request_id == req.id)
        .order_by(EmailOtpRecord.created_at.desc())
        .first()
    )
    if not otp_rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="OTP record not found")

    now = datetime.now(timezone.utc)
    expires_at = otp_rec.expires_at if otp_rec.expires_at.tzinfo else otp_rec.expires_at.replace(tzinfo=timezone.utc)
    if now > expires_at:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Verification code expired")

    if not hmac.compare_digest(_hash_otp(payload.otp_code.strip()), otp_rec.otp_hash):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid verification code")

    otp_rec.verified = True
    auto_approved = False

    # If email was pre-invited by an admin for that organisation, auto-activate!
    if req.request_type == "join_org" and req.organisation_id and req.status == "pending":
        invite = (
            db.query(AllowedEmailInvite)
            .filter(
                AllowedEmailInvite.email == req.email,
                AllowedEmailInvite.organisation_id == req.organisation_id,
                AllowedEmailInvite.used == False,  # noqa: E712
            )
            .first()
        )
        if invite:
            db.add(
                User(
                    email=req.email,
                    full_name=req.full_name,
                    password_hash=req.password_hash,
                    role=invite.role,
                    organisation_id=req.organisation_id,
                    is_active=True,
                )
            )
            invite.used = True
            req.status = "approved"
            req.reviewed_by = f"invite:{invite.invited_by}"
            req.reviewed_at = now
            auto_approved = True

    db.commit()
    return OtpVerifyResponse(
        request_id=req.id,
        email_verified=True,
        auto_approved=auto_approved,
        status=req.status,
        message=(
            "Email verified and pre-invited account activated. You can now sign in."
            if auto_approved
            else "Email verified. Your request is now pending administrator approval."
        ),
    )


@router.get("/access-requests", response_model=list[AccessRequestOut])
def list_access_requests(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[AccessRequestOut]:
    if current_user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required")

    query = db.query(AccessRequest)
    if current_user.organisation_id == "ORG-001":
        rows = query.filter(
            (AccessRequest.organisation_id == current_user.organisation_id)
            | (AccessRequest.request_type == "create_org")
        ).order_by(AccessRequest.created_at.desc()).all()
    else:
        rows = query.filter(
            AccessRequest.organisation_id == current_user.organisation_id
        ).order_by(AccessRequest.created_at.desc()).all()

    out: list[AccessRequestOut] = []
    for r in rows:
        otp = (
            db.query(EmailOtpRecord)
            .filter(EmailOtpRecord.request_id == r.id)
            .order_by(EmailOtpRecord.created_at.desc())
            .first()
        )
        out.append(
            _to_request_out(
                r,
                email_verified=bool(otp and otp.verified),
                delivery_mode=otp.delivery_mode if otp else "local_dev_preview",
            )
        )
    return out


@router.post("/access-requests/{request_id}/decision", response_model=AccessRequestOut)
def decide_access_request(
    request_id: str,
    payload: AccessDecisionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AccessRequestOut:
    if current_user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required")

    req = db.query(AccessRequest).filter(AccessRequest.id == request_id).first()
    if not req:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Access request not found")

    if req.request_type == "join_org" and req.organisation_id != current_user.organisation_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot review another organisation's request")
    if req.request_type == "create_org" and current_user.organisation_id != "ORG-001":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only platform admin can approve new organisations")
    if req.status != "pending":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Request already {req.status}")

    now = datetime.now(timezone.utc)
    if payload.decision == "approve":
        target_org_id = req.organisation_id
        user_role = payload.role
        if req.request_type == "create_org":
            target_org_id = f"ORG-{uuid.uuid4().hex[:5].upper()}"
            db.add(
                Organisation(
                    id=target_org_id,
                    name=req.requested_org_name or "New Organisation",
                    domain=req.requested_org_domain or "org.local",
                    settings_json=json.dumps(
                        {
                            "retention_days": 90,
                            "require_human_approval": True,
                            "max_upload_size_mb": 25,
                            "llm_enabled": False,
                            "notify_critical_email": True,
                        }
                    ),
                )
            )
            user_role = "admin"

        db.add(
            User(
                email=req.email,
                full_name=req.full_name,
                password_hash=req.password_hash,
                role=user_role,
                organisation_id=target_org_id or "ORG-001",
                is_active=True,
            )
        )
        req.organisation_id = target_org_id
        req.status = "approved"
    else:
        req.status = "rejected"

    req.reviewed_by = current_user.email
    req.reviewed_at = now
    db.commit()
    db.refresh(req)
    otp = (
        db.query(EmailOtpRecord)
        .filter(EmailOtpRecord.request_id == req.id)
        .order_by(EmailOtpRecord.created_at.desc())
        .first()
    )
    return _to_request_out(req, email_verified=bool(otp and otp.verified))


@router.get("/invites", response_model=list[InviteOut])
def list_invites(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[InviteOut]:
    if current_user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required")
    rows = (
        db.query(AllowedEmailInvite)
        .filter(AllowedEmailInvite.organisation_id == current_user.organisation_id)
        .order_by(AllowedEmailInvite.created_at.desc())
        .all()
    )
    return [
        InviteOut(
            id=i.id,
            email=i.email,
            organisation_id=i.organisation_id,
            role=i.role,
            invited_by=i.invited_by,
            used=i.used,
            created_at=i.created_at,
        )
        for i in rows
    ]


@router.post("/invites", response_model=InviteOut, status_code=status.HTTP_201_CREATED)
def create_invite(
    payload: InviteCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> InviteOut:
    if current_user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required")
    existing = (
        db.query(AllowedEmailInvite)
        .filter(
            AllowedEmailInvite.email == payload.email,
            AllowedEmailInvite.organisation_id == current_user.organisation_id,
            AllowedEmailInvite.used == False,  # noqa: E712
        )
        .first()
    )
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already invited")

    inv = AllowedEmailInvite(
        id=f"INV-{uuid.uuid4().hex[:6].upper()}",
        email=payload.email,
        organisation_id=current_user.organisation_id,
        role=payload.role,
        invited_by=current_user.email,
        used=False,
    )
    db.add(inv)
    db.commit()
    db.refresh(inv)
    return InviteOut(
        id=inv.id,
        email=inv.email,
        organisation_id=inv.organisation_id,
        role=inv.role,
        invited_by=inv.invited_by,
        used=inv.used,
        created_at=inv.created_at,
    )


@router.delete("/invites/{invite_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_invite(
    invite_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    if current_user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required")
    inv = (
        db.query(AllowedEmailInvite)
        .filter(
            AllowedEmailInvite.id == invite_id,
            AllowedEmailInvite.organisation_id == current_user.organisation_id,
        )
        .first()
    )
    if not inv:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invite not found")
    db.delete(inv)
    db.commit()


@router.patch("/users/{user_id}/access", response_model=UserOut)
def update_user_access(
    user_id: int,
    payload: UserAccessUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> UserOut:
    if current_user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required")
    target = (
        db.query(User)
        .filter(User.id == user_id, User.organisation_id == current_user.organisation_id)
        .first()
    )
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if target.id == current_user.id and not payload.is_active:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot disable your own admin account")

    target.is_active = payload.is_active
    if payload.role:
        target.role = payload.role
    db.commit()
    db.refresh(target)
    return UserOut(
        id=target.id,
        email=target.email,
        full_name=target.full_name,
        role=target.role,
        organisation_id=target.organisation_id,
    )
