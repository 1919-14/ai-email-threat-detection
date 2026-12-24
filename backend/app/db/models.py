"""SQLAlchemy 2 models for the canonical 11-table MySQL schema.

Source of truth: ``db/schema.sql`` (see also ``docs/diagrams/06_er_canonical.png``).
Columns, enum values, foreign keys, cascades, unique keys and JSON columns match the
schema; the Alembic migration ``0001_initial_schema`` creates the same tables.
"""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    CHAR,
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.mysql import MEDIUMTEXT
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

MYSQL_TABLE_OPTIONS = {"mysql_charset": "utf8mb4", "mysql_collate": "utf8mb4_0900_ai_ci"}


class Base(DeclarativeBase):
    """Declarative base for all tables."""


class MailAccount(Base):
    __tablename__ = "mail_account"
    __table_args__ = MYSQL_TABLE_OPTIONS

    account_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String(20), nullable=False)
    address: Mapped[str] = mapped_column(String(320), nullable=False, unique=True)
    auth_type: Mapped[str] = mapped_column(String(20), nullable=False)
    secret_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_sync: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="active", server_default="active"
    )
    # Phase 9 additions (documented in docs/03_database.md): per-user ownership and Gmail vault.
    owner_user_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey("analyst.analyst_id", ondelete="SET NULL"),
        nullable=True,
    )
    gmail_account_id: Mapped[str | None] = mapped_column(String(128), nullable=True, unique=True)
    access_token_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    refresh_token_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    granted_scopes: Mapped[str | None] = mapped_column(Text, nullable=True)
    token_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    watch_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    history_cursor: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sync_status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="idle", server_default="idle"
    )
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    sync_total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sync_processed: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sync_started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    sync_phase: Mapped[str | None] = mapped_column(String(20), nullable=True)
    analysis_total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    analysis_processed: Mapped[int | None] = mapped_column(Integer, nullable=True)

    emails: Mapped[list[Email]] = relationship(back_populates="account", passive_deletes=True)
    owner: Mapped[Analyst | None] = relationship(foreign_keys=[owner_user_id])


class Analyst(Base):
    __tablename__ = "analyst"
    __table_args__ = MYSQL_TABLE_OPTIONS

    analyst_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(320), nullable=False, unique=True)
    role: Mapped[str] = mapped_column(Enum("admin", "user", name="analyst_role"), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    google_sub: Mapped[str | None] = mapped_column(String(255), nullable=True, unique=True)

    feedbacks: Mapped[list[Feedback]] = relationship(back_populates="analyst", passive_deletes=True)


class Email(Base):
    __tablename__ = "email"
    __table_args__ = (
        UniqueConstraint("account_id", "message_hash", name="uq_msg"),
        UniqueConstraint("account_id", "gmail_message_id", name="uq_email_account_gmail_message"),
        Index("ix_email_folder", "folder"),
        MYSQL_TABLE_OPTIONS,
    )

    email_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    account_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("mail_account.account_id"), nullable=False
    )
    message_id: Mapped[str] = mapped_column(String(512), nullable=False)
    sender: Mapped[str | None] = mapped_column(String(512), nullable=True)
    sender_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    subject: Mapped[str | None] = mapped_column(Text, nullable=True)
    received_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    raw_headers: Mapped[str | None] = mapped_column(
        Text().with_variant(MEDIUMTEXT(), "mysql"), nullable=True
    )
    body: Mapped[str | None] = mapped_column(
        Text().with_variant(MEDIUMTEXT(), "mysql"), nullable=True
    )
    raw_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    message_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    status: Mapped[str] = mapped_column(
        Enum("fetched", "parsed", "analyzing", "done", "failed", name="email_status"),
        nullable=False,
        default="fetched",
        server_default="fetched",
    )
    # Documented addition to the canonical ER (docs/03): rejection reason code/detail.
    parse_error: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Phase 9 Gmail ecosystem additions.
    gmail_message_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    gmail_thread_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    gmail_label_ids: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    folder: Mapped[str] = mapped_column(
        String(32), nullable=False, default="inbox", server_default="inbox"
    )
    # Phase 9.9 consumer read state: drives unread counts and Inbox filters.
    is_read: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="0"
    )
    read_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # Phase 9.9 Sent mailbox copy recipients (To/Cc display).
    recipients: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    # Remote <img src="http..."> references from HTML (never fetched at ingest).
    remote_images: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True)

    account: Mapped[MailAccount] = relationship(back_populates="emails")
    sender_geo: Mapped[SenderGeo | None] = relationship(
        back_populates="email", uselist=False, cascade="all, delete-orphan", passive_deletes=True
    )
    links: Mapped[list[Link]] = relationship(
        back_populates="email", cascade="all, delete-orphan", passive_deletes=True
    )
    attachments: Mapped[list[Attachment]] = relationship(
        back_populates="email", cascade="all, delete-orphan", passive_deletes=True
    )
    threat_report: Mapped[ThreatReport | None] = relationship(
        back_populates="email", uselist=False, cascade="all, delete-orphan", passive_deletes=True
    )


class SenderGeo(Base):
    __tablename__ = "sender_geo"
    __table_args__ = MYSQL_TABLE_OPTIONS

    geo_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    email_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("email.email_id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )
    sender_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    country: Mapped[str | None] = mapped_column(String(80), nullable=True)
    city: Mapped[str | None] = mapped_column(String(120), nullable=True)
    latitude: Mapped[Decimal | None] = mapped_column(Numeric(9, 6), nullable=True)
    longitude: Mapped[Decimal | None] = mapped_column(Numeric(9, 6), nullable=True)

    email: Mapped[Email] = relationship(back_populates="sender_geo")


class ReferencePage(Base):
    __tablename__ = "reference_page"
    __table_args__ = MYSQL_TABLE_OPTIONS

    page_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    brand: Mapped[str] = mapped_column(String(120), nullable=False)
    login_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    allowed_domains: Mapped[list[str] | dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    screenshot_path: Mapped[str | None] = mapped_column(String(512), nullable=True)

    links: Mapped[list[Link]] = relationship(back_populates="reference_page", passive_deletes=True)


class Link(Base):
    __tablename__ = "link"
    __table_args__ = MYSQL_TABLE_OPTIONS

    link_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    email_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("email.email_id", ondelete="CASCADE"), nullable=False
    )
    page_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("reference_page.page_id"), nullable=True
    )
    url: Mapped[str] = mapped_column(Text, nullable=False)
    domain: Mapped[str | None] = mapped_column(String(255), nullable=True)
    anchor_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    final_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    dns_result: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    screenshot_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # Documented addition to the canonical ER (docs/03): anchor text domain vs link domain flag.
    is_domain_mismatch: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("0")
    )

    email: Mapped[Email] = relationship(back_populates="links")
    reference_page: Mapped[ReferencePage | None] = relationship(back_populates="links")


class Attachment(Base):
    __tablename__ = "attachment"
    __table_args__ = (
        Index("ix_attachment_sha256", "sha256"),
        MYSQL_TABLE_OPTIONS,
    )

    attachment_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    email_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("email.email_id", ondelete="CASCADE"), nullable=False
    )
    file_name: Mapped[str | None] = mapped_column(String(512), nullable=True)
    file_type: Mapped[str | None] = mapped_column(String(127), nullable=True)
    sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    size: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    is_inline_image: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("0")
    )
    file_path: Mapped[str | None] = mapped_column(String(512), nullable=True)

    email: Mapped[Email] = relationship(back_populates="attachments")


class ThreatReport(Base):
    __tablename__ = "threat_report"
    __table_args__ = MYSQL_TABLE_OPTIONS

    report_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    email_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("email.email_id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )
    risk_score: Mapped[Decimal] = mapped_column(Numeric(5, 2), nullable=False)
    risk_level: Mapped[str] = mapped_column(
        Enum("low", "medium", "high", "critical", name="risk_level"), nullable=False
    )
    is_incomplete: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("0")
    )
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.current_timestamp()
    )

    email: Mapped[Email] = relationship(back_populates="threat_report")
    analysis_results: Mapped[list[AnalysisResult]] = relationship(
        back_populates="report", cascade="all, delete-orphan", passive_deletes=True
    )
    explanation: Mapped[Explanation | None] = relationship(
        back_populates="report", uselist=False, cascade="all, delete-orphan", passive_deletes=True
    )
    feedbacks: Mapped[list[Feedback]] = relationship(
        back_populates="report", cascade="all, delete-orphan", passive_deletes=True
    )


class AnalysisResult(Base):
    __tablename__ = "analysis_result"
    __table_args__ = MYSQL_TABLE_OPTIONS

    result_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    report_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("threat_report.report_id", ondelete="CASCADE"), nullable=False
    )
    module: Mapped[str] = mapped_column(
        Enum("text", "link", "image", "document", name="analysis_module"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    verdict: Mapped[str | None] = mapped_column(String(40), nullable=True)
    score: Mapped[Decimal | None] = mapped_column(Numeric(5, 4), nullable=True)
    evidence: Mapped[list[dict[str, Any]] | dict[str, Any] | None] = mapped_column(
        JSON, nullable=True
    )
    model_version: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.current_timestamp()
    )

    report: Mapped[ThreatReport] = relationship(back_populates="analysis_results")


class Explanation(Base):
    __tablename__ = "explanation"
    __table_args__ = MYSQL_TABLE_OPTIONS

    explanation_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    report_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("threat_report.report_id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
    )
    llm_model: Mapped[str | None] = mapped_column(String(80), nullable=True)
    explanation_text: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.current_timestamp()
    )

    report: Mapped[ThreatReport] = relationship(back_populates="explanation")


class Feedback(Base):
    __tablename__ = "feedback"
    __table_args__ = MYSQL_TABLE_OPTIONS

    feedback_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    report_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("threat_report.report_id", ondelete="CASCADE"), nullable=False
    )
    analyst_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("analyst.analyst_id"), nullable=False
    )
    label: Mapped[str] = mapped_column(
        Enum("correct", "false_positive", "false_negative", name="feedback_label"),
        nullable=False,
    )
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.current_timestamp()
    )

    report: Mapped[ThreatReport] = relationship(back_populates="feedbacks")
    analyst: Mapped[Analyst] = relationship(back_populates="feedbacks")


class AllowedSender(Base):
    """Per-user Special Queue trust allowlist entry (emailaddress or domain)."""

    __tablename__ = "allowed_sender"
    __table_args__ = (
        UniqueConstraint("user_id", "kind", "value", name="uq_allowed_sender_user_kind_value"),
        Index("ix_allowed_sender_user_id", "user_id"),
        MYSQL_TABLE_OPTIONS,
    )

    allowed_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("analyst.analyst_id", ondelete="CASCADE"), nullable=False
    )
    kind: Mapped[str] = mapped_column(
        Enum("email", "domain", name="allowed_sender_kind"), nullable=False
    )
    value: Mapped[str] = mapped_column(String(320), nullable=False)
    note: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.current_timestamp()
    )

    user: Mapped[Analyst] = relationship()


class MailboxActionAudit(Base):
    """Audit trail for every mailbox/allowlist/send action performed on behalf of a user."""

    __tablename__ = "mailbox_action_audit"
    __table_args__ = (
        Index("ix_mailbox_action_audit_user_id", "user_id"),
        Index("ix_mailbox_action_audit_account_id", "account_id"),
        Index("ix_mailbox_action_audit_action", "action"),
        Index("ix_mailbox_action_audit_created_at", "created_at"),
        MYSQL_TABLE_OPTIONS,
    )

    audit_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    user_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("analyst.analyst_id", ondelete="SET NULL"), nullable=True
    )
    account_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("mail_account.account_id", ondelete="SET NULL"), nullable=True
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    message_id: Mapped[str | None] = mapped_column(String(512), nullable=True)
    labels_before: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    labels_after: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    result: Mapped[str] = mapped_column(
        String(32), nullable=False, default="ok", server_default="ok"
    )
    detail: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.current_timestamp()
    )


class GmailLabel(Base):
    """Per-account cache of Gmail label names to Gmail label IDs."""

    __tablename__ = "gmail_label"
    __table_args__ = (
        UniqueConstraint("account_id", "name", name="uq_gmail_label_account_name"),
        Index("ix_gmail_label_account_id", "account_id"),
        MYSQL_TABLE_OPTIONS,
    )

    label_cache_id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    account_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("mail_account.account_id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    gmail_label_id: Mapped[str] = mapped_column(String(255), nullable=False)
    kind: Mapped[str] = mapped_column(
        String(20), nullable=False, default="system", server_default="system"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.current_timestamp()
    )


class GmailPushEvent(Base):
    """Processed Pub/Sub push message IDs for replay/duplicate suppression."""

    __tablename__ = "gmail_push_event"
    __table_args__ = (
        Index("ix_gmail_push_event_account_id", "account_id"),
        MYSQL_TABLE_OPTIONS,
    )

    message_id: Mapped[str] = mapped_column(String(255), primary_key=True)
    account_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("mail_account.account_id", ondelete="SET NULL"), nullable=True
    )
    history_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    received_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.current_timestamp()
    )


class OAuthState(Base):
    """Short-lived server-side OAuth state + encrypted PKCE verifier (single use)."""

    __tablename__ = "oauth_state"
    __table_args__ = (
        Index("ix_oauth_state_expires_at", "expires_at"),
        MYSQL_TABLE_OPTIONS,
    )

    state_hash: Mapped[str] = mapped_column(CHAR(64), primary_key=True)
    provider: Mapped[str] = mapped_column(
        String(20), nullable=False, default="google", server_default="google"
    )
    purpose: Mapped[str] = mapped_column(
        String(20), nullable=False, default="login", server_default="login"
    )
    user_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("analyst.analyst_id", ondelete="CASCADE"), nullable=True
    )
    code_verifier_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    next_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, server_default=func.current_timestamp()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
