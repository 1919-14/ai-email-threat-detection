"""Request/response schemas for explicit Gmail compose/reply/send."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class AttachmentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filename: str = Field(min_length=1, max_length=255)
    content_type: str = Field(default="application/octet-stream", max_length=127)
    data_base64: str = Field(min_length=1, max_length=8_000_000)


class ComposeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    account_id: int | None = Field(default=None, ge=1)
    to: list[str] = Field(min_length=1, max_length=50)
    cc: list[str] = Field(default_factory=list, max_length=50)
    bcc: list[str] = Field(default_factory=list, max_length=50)
    subject: str = Field(default="", max_length=998)
    body: str = Field(min_length=1, max_length=50_000)
    attachments: list[AttachmentIn] = Field(default_factory=list, max_length=5)
    confirmed: bool = False


class ReplyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    body: str = Field(min_length=1, max_length=50_000)
    attachments: list[AttachmentIn] = Field(default_factory=list, max_length=5)
    to: str | None = Field(default=None, min_length=3, max_length=320)
    subject: str | None = Field(default=None, max_length=998)
    confirmed: bool = False


class SendResponse(BaseModel):
    message_id: str
    thread_id: str | None = None
    status: str = "sent"
    audit_id: int | None = None
