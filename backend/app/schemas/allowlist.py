"""Schemas for the per-user Special Queue allowlist."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class AllowlistCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["email", "domain"] | None = None
    value: str = Field(min_length=1, max_length=320)
    note: str | None = Field(default=None, max_length=500)


class AllowlistOut(BaseModel):
    allowed_id: int
    user_id: int
    owner_email: str | None = None
    kind: str
    value: str
    note: str | None = None
    created_at: datetime | None = None


class AllowlistDeleteOut(BaseModel):
    allowed_id: int
    deleted: bool = True
