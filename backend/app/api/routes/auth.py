"""Authentication and organisation/department access-request routes."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.security import create_access_token, get_current_user, hash_password, verify_password
from app.database.session import get_db
from app.models.db_models import AccessRequest, Organisation, User
from app.schemas.auth import (
    AccessDecisionRequest,
    AccessRequestCreate,
    AccessRequestOut,
    LoginRequest,
    OrganisationPublicOut,
    TokenResponse,
    UserOut,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _to_request_out(r: AccessRequest) -> AccessRequestOut:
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
    db.commit()
    db.refresh(req)
    return _to_request_out(req)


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

    return [_to_request_out(r) for r in rows]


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
    return _to_request_out(req)
