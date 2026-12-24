"""Schemas for Google OAuth sign-in and Gmail connection status (Phase 9)."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class GoogleExchangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=1, max_length=1024)


class GmailConnectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    next: str | None = Field(default=None, max_length=512)


class GmailConnectOut(BaseModel):
    authorize_url: str


class GmailDisconnectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    account_id: int | None = Field(default=None, ge=1)


class GmailAccountStatusOut(BaseModel):
    account_id: int
    address: str
    gmail_account_id: str | None = None
    granted_scopes: list[str] = []
    status: str
    sync_status: str
    sync_total: int | None = None
    sync_processed: int | None = None
    sync_started_at: datetime | None = None
    sync_phase: str | None = None
    analysis_total: int | None = None
    analysis_processed: int | None = None
    token_expires_at: datetime | None = None
    watch_expires_at: datetime | None = None
    last_sync: datetime | None = None
    last_error: str | None = None


class GmailStatusOut(BaseModel):
    connected: bool
    required_scopes: list[str] = []
    accounts: list[GmailAccountStatusOut] = []
    pending_analysis: int = 0
