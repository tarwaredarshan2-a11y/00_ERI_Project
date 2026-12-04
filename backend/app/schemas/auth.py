"""Pydantic schemas for authentication, user identity, and organisation access requests."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, field_validator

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
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters")
        return v


class AccessRequestOut(BaseModel):
    id: str
    email: str
    full_name: str
    request_type: str
    organisation_id: str | None
    requested_org_name: str | None
    requested_org_domain: str | None
    department: str
    justification: str
    status: str
    reviewed_by: str | None
    created_at: datetime
    reviewed_at: datetime | None


class AccessDecisionRequest(BaseModel):
    decision: Literal["approve", "reject"]
    role: Literal["analyst", "admin"] = "analyst"
