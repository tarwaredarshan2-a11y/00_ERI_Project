"""Pydantic schemas for authentication, user identity, and organisation access requests."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def _validate_email_str(v: str) -> str:
    cleaned = v.strip().lower()
    if not EMAIL_RE.match(cleaned):
        raise ValueError("Please provide a valid email address")
    return cleaned


class LoginRequest(BaseModel):
    email: str
    password: str

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        return _validate_email_str(v)


class UserOut(BaseModel):
    id: int
    email: str
    full_name: str
    role: str
    organisation_id: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class OrganisationPublicOut(BaseModel):
    id: str
    name: str
    domain: str


class AccessRequestCreate(BaseModel):
    email: str
    full_name: str
    password: str
    request_type: Literal["join_org", "create_org"] = "join_org"
    organisation_id: str | None = None
    requested_org_name: str | None = None
    requested_org_domain: str | None = None
    department: str = "Security Operations"
    justification: str = ""
    requested_org_description: str = ""
    intended_use: str = ""
    team_size: int | None = Field(default=None, ge=1, le=10000)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        return _validate_email_str(v)

    @field_validator("full_name")
    @classmethod
    def check_full_name(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 characters")
        return cleaned

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        if len(v) < 12:
            raise ValueError("Password must be at least 12 characters")
        return v


class AccessRequestOut(BaseModel):
    id: str
    email: str
    full_name: str
    request_type: str
    organisation_id: str | None
    requested_org_name: str | None
    requested_org_domain: str | None
    requested_org_description: str = ""
    intended_use: str = ""
    team_size: int | None = None
    department: str
    justification: str
    status: str
    owner_notification_status: str = "not_configured"
    owner_notification_error: str = ""
    applicant_notification_status: str = "not_sent"
    applicant_notification_error: str = ""
    review_reason: str = ""
    email_verified: bool = False
    delivery_mode: str = "local_dev_preview"
    dev_otp_preview: str | None = None
    reviewed_by: str | None
    created_at: datetime
    reviewed_at: datetime | None


class AccessDecisionRequest(BaseModel):
    decision: Literal["approve", "reject"]
    role: Literal["analyst", "admin"] = "analyst"
    reason: str = Field(default="", max_length=500)


class OtpVerifyRequest(BaseModel):
    request_id: str
    otp_code: str


class OtpVerifyResponse(BaseModel):
    request_id: str
    email_verified: bool
    auto_approved: bool
    status: str
    message: str


class InviteCreateRequest(BaseModel):
    email: str
    role: Literal["analyst", "admin"] = "analyst"

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        return _validate_email_str(v)


class InviteOut(BaseModel):
    id: str
    email: str
    organisation_id: str
    role: str
    invited_by: str
    used: bool
    created_at: datetime


class UserAccessUpdateRequest(BaseModel):
    is_active: bool
    role: Literal["analyst", "admin"] | None = None
