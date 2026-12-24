from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field, field_validator

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=1024)

    @field_validator("email")
    @classmethod
    def _validate_email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if len(cleaned) < 3 or not _EMAIL_RE.fullmatch(cleaned):
            raise ValueError("value is not a valid email address")
        # ``.local`` demo addresses are allowed (for example analyst@aetd.local).
        return cleaned


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    analyst_id: int
    name: str
    email: str
    role: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut
