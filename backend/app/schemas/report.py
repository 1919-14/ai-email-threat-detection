"""Response schemas for the read-only email and report APIs."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel


class ReportBrief(BaseModel):
    report_id: int
    risk_score: float
    risk_level: str
    is_incomplete: bool


class EmailListItem(BaseModel):
    email_id: int
    account_id: int
    message_id: str
    subject: str | None = None
    sender: str | None = None
    received_at: datetime | None = None
    status: str
    parse_error: str | None = None
    folder: str = "inbox"
    snippet: str | None = None
    is_read: bool = False
    read_at: datetime | None = None
    recipients: str | None = None
    report: ReportBrief | None = None


class EmailListOut(BaseModel):
    items: list[EmailListItem]
    total: int
    limit: int
    offset: int


class LinkOut(BaseModel):
    link_id: int
    url: str
    domain: str | None = None
    anchor_text: str | None = None
    is_domain_mismatch: bool


class AttachmentOut(BaseModel):
    attachment_id: int
    file_name: str | None = None
    file_type: str | None = None
    sha256: str
    size: int | None = None
    is_inline_image: bool
    safe_image: bool = False


class SenderGeoOut(BaseModel):
    """GeoLite2 estimate for the sending server; headers can be forged."""

    sender_ip: str
    country: str | None = None
    city: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    label: str = "sending server location"


class AuthResultsOut(BaseModel):
    spf: str | None = None
    dkim: str | None = None
    dmarc: str | None = None


class HeaderAnomalyOut(BaseModel):
    code: str
    detail: str


class RemoteImageOut(BaseModel):
    url: str
    domain: str
    alt: str | None = None
    width: int | None = None
    height: int | None = None
    is_tracking: bool = False


class ThreadMessageOut(BaseModel):
    """One message in a conversation thread for Gmail-like stacked reading."""

    email_id: int
    subject: str | None = None
    sender: str | None = None
    recipients: str | None = None
    received_at: datetime | None = None
    status: str
    folder: str = "inbox"
    is_read: bool = False
    read_at: datetime | None = None
    body: str | None = None
    sender_ip: str | None = None
    sender_geo: SenderGeoOut | None = None
    auth_results: AuthResultsOut | None = None
    header_anomalies: list[HeaderAnomalyOut] = []
    links: list[LinkOut] = []
    attachments: list[AttachmentOut] = []
    report: ReportBrief | None = None
    gmail_thread_id: str | None = None
    remote_images: list[RemoteImageOut] = []
    images_restricted: bool = False


class EmailDetailOut(EmailListItem):
    """Email with plain-text body and link/attachment metadata (never raw HTML or file paths)."""

    body: str | None = None
    sender_ip: str | None = None
    sender_geo: SenderGeoOut | None = None
    auth_results: AuthResultsOut | None = None
    header_anomalies: list[HeaderAnomalyOut] = []
    links: list[LinkOut] = []
    attachments: list[AttachmentOut] = []
    gmail_thread_id: str | None = None
    remote_images: list[RemoteImageOut] = []
    images_restricted: bool = False
    thread: list[ThreadMessageOut] = []


class EvidenceOut(BaseModel):
    code: str
    severity: str
    detail: str


class ModuleResultOut(BaseModel):
    module: str
    status: str
    label: str | None = None
    score: float | None = None
    evidence: list[EvidenceOut] = []
    model_version: str | None = None


class ReportListItem(BaseModel):
    report_id: int
    email_id: int
    subject: str | None = None
    sender: str | None = None
    received_at: datetime | None = None
    risk_score: float
    risk_level: str
    is_incomplete: bool
    created_at: datetime
    folder: str = "inbox"


class ReportListOut(BaseModel):
    items: list[ReportListItem]
    total: int
    limit: int
    offset: int


class ReportDetailOut(ReportListItem):
    summary: str | None = None
    modules: list[ModuleResultOut] = []
    email: EmailDetailOut


class ExplanationOut(BaseModel):
    report_id: int
    explanation_text: str
    llm_model: str
    cached: bool = False
    created_at: datetime | None = None


class FolderOut(BaseModel):
    key: str
    name: str
    label_name: str | None = None
    count: int = 0
    unread_count: int = 0


class RecipientSuggestionOut(BaseModel):
    email: str
    name: str | None = None


class EmailReadOut(BaseModel):
    email_id: int
    is_read: bool
    read_at: datetime | None = None


class MoveRequest(BaseModel):
    folder: str


class MailboxActionOut(BaseModel):
    email_id: int
    folder: str
    action: str
    changed: bool
    labels_before: list[str] = []
    labels_after: list[str] = []
