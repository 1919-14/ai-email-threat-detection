"""SOC schemas: global overview metrics, threat queue, health and audit (Phase 9.8)."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel


class SocOverviewOut(BaseModel):
    emails_total: int
    emails_processed: int
    reports_total: int
    incomplete_reports: int
    high_critical: int
    inbox: int
    special_queue: int
    verified: int
    quarantined: int
    spam: int
    custom_folders: int
    allowlisted: int
    failed_modules: int
    accounts_total: int
    gmail_connected: int
    sync_errors: int
    watch_active: int
    audit_events: int
    last_sync: datetime | None = None


class SocThreatOut(BaseModel):
    report_id: int
    email_id: int
    subject: str | None = None
    sender: str | None = None
    received_at: datetime | None = None
    created_at: datetime
    risk_score: float
    risk_level: str
    is_incomplete: bool
    folder: str = "inbox"
    owner_email: str | None = None
    account_address: str | None = None


class SocThreatListOut(BaseModel):
    items: list[SocThreatOut]
    total: int
    limit: int
    offset: int


class SocAccountHealthOut(BaseModel):
    account_id: int
    provider: str
    address: str
    auth_type: str
    status: str
    owner_user_id: int | None = None
    owner_email: str | None = None
    last_sync: datetime | None = None
    sync_status: str
    last_error: str | None = None
    watch_expires_at: datetime | None = None
    watch_active: bool = False
    token_expires_at: datetime | None = None
    has_gmail_tokens: bool = False


class SocAuditOut(BaseModel):
    audit_id: int
    user_id: int | None = None
    user_email: str | None = None
    account_id: int | None = None
    account_address: str | None = None
    action: str
    message_id: str | None = None
    labels_before: list[str] = []
    labels_after: list[str] = []
    result: str
    detail: str | None = None
    created_at: datetime


class SocAuditListOut(BaseModel):
    items: list[SocAuditOut]
    total: int
    limit: int
    offset: int
