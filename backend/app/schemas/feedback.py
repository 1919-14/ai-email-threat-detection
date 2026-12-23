"""Request/response schemas for report feedback and export."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

FeedbackLabel = Literal["correct", "false_positive", "false_negative"]


class FeedbackCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: FeedbackLabel
    comment: str | None = Field(default=None, max_length=2000)

    @field_validator("comment")
    @classmethod
    def _clean_comment(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class FeedbackOut(BaseModel):
    feedback_id: int
    report_id: int
    analyst_id: int
    label: str
    comment: str | None = None
    created_at: datetime | None = None


class FeedbackExportRowOut(BaseModel):
    feedback_id: int
    report_id: int
    email_id: int
    label: str
    comment: str | None = None
    created_at: str
    risk_level: str
    risk_score: float
    is_incomplete: bool
    analyst_id: int
    analyst_email: str


class FeedbackExportOut(BaseModel):
    items: list[FeedbackExportRowOut]
    total: int
