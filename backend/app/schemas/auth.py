"""Pydantic request and response schemas for WebSentry authentication."""

from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

_HAS_LETTER_RE = re.compile(r"[A-Za-z]")
_HAS_DIGIT_RE = re.compile(r"\d")


class UserRegisterRequest(BaseModel):
    """Validated payload for ``POST /api/auth/register``."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    full_name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=72)

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, value: str) -> str:
        if len(value.encode("utf-8")) > 72:
            raise ValueError("Password must not exceed 72 UTF-8 bytes.")
        if not _HAS_LETTER_RE.search(value) or not _HAS_DIGIT_RE.search(value):
            raise ValueError(
                "Password must contain at least one letter and one number."
            )
        return value


class UserLoginRequest(BaseModel):
    """Validated payload for ``POST /api/auth/login``."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)


class UserResponse(BaseModel):
    """Safe user profile returned by APIs (explicitly omits ``password_hash``)."""

    user_id: str
    email: EmailStr
    full_name: str
    role: str
    is_active: bool
    created_at: str


class TokenResponse(BaseModel):
    """Response payload for ``POST /api/auth/login``."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserResponse


class LogoutResponse(BaseModel):
    """Response payload for ``POST /api/auth/logout``."""

    detail: str
