"""initial 11-table schema

Canonical MySQL 8.4 schema from ``db/schema.sql``.

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-23

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision: str = "0001_initial"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE_OPTIONS = {
    "mysql_charset": "utf8mb4",
    "mysql_collate": "utf8mb4_0900_ai_ci",
}


def upgrade() -> None:
    op.create_table(
        "mail_account",
        sa.Column("account_id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("provider", sa.String(length=20), nullable=False),
        sa.Column("address", sa.String(length=320), nullable=False),
        sa.Column("auth_type", sa.String(length=20), nullable=False),
        sa.Column("secret_encrypted", sa.Text(), nullable=True),
        sa.Column("last_sync", sa.DateTime(), nullable=True),
        sa.Column("status", sa.String(length=20), server_default="active", nullable=False),
        sa.PrimaryKeyConstraint("account_id"),
        sa.UniqueConstraint("address"),
        **TABLE_OPTIONS,
    )

    op.create_table(
        "analyst",
        sa.Column("analyst_id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("role", sa.Enum("admin", "analyst", name="analyst_role"), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.PrimaryKeyConstraint("analyst_id"),
        sa.UniqueConstraint("email"),
        **TABLE_OPTIONS,
    )

    op.create_table(
        "reference_page",
        sa.Column("page_id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("brand", sa.String(length=120), nullable=False),
        sa.Column("login_url", sa.String(length=2048), nullable=False),
        sa.Column("allowed_domains", sa.JSON(), nullable=True),
        sa.Column("screenshot_path", sa.String(length=512), nullable=True),
        sa.PrimaryKeyConstraint("page_id"),
        **TABLE_OPTIONS,
    )

    op.create_table(
        "email",
        sa.Column("email_id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("account_id", sa.BigInteger(), nullable=False),
        sa.Column("message_id", sa.String(length=512), nullable=False),
        sa.Column("sender", sa.String(length=512), nullable=True),
        sa.Column("sender_ip", sa.String(length=45), nullable=True),
        sa.Column("subject", sa.Text(), nullable=True),
        sa.Column("received_at", sa.DateTime(), nullable=True),
        sa.Column("raw_headers", mysql.MEDIUMTEXT(), nullable=True),
        sa.Column("body", mysql.MEDIUMTEXT(), nullable=True),
        sa.Column("raw_path", sa.String(length=512), nullable=True),
        sa.Column("message_hash", sa.CHAR(length=64), nullable=False),
        sa.Column(
            "status",
            sa.Enum("fetched", "parsed", "analyzing", "done", "failed", name="email_status"),
            server_default="fetched",
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["account_id"], ["mail_account.account_id"]),
        sa.PrimaryKeyConstraint("email_id"),
        sa.UniqueConstraint("account_id", "message_hash", name="uq_msg"),
        **TABLE_OPTIONS,
    )

    op.create_table(
        "sender_geo",
        sa.Column("geo_id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("email_id", sa.BigInteger(), nullable=False),
        sa.Column("sender_ip", sa.String(length=45), nullable=True),
        sa.Column("country", sa.String(length=80), nullable=True),
        sa.Column("city", sa.String(length=120), nullable=True),
        sa.Column("latitude", sa.Numeric(precision=9, scale=6), nullable=True),
        sa.Column("longitude", sa.Numeric(precision=9, scale=6), nullable=True),
        sa.ForeignKeyConstraint(["email_id"], ["email.email_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("geo_id"),
        sa.UniqueConstraint("email_id"),
        **TABLE_OPTIONS,
    )

    op.create_table(
        "link",
        sa.Column("link_id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("email_id", sa.BigInteger(), nullable=False),
        sa.Column("page_id", sa.BigInteger(), nullable=True),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=True),
        sa.Column("anchor_text", sa.Text(), nullable=True),
        sa.Column("final_url", sa.Text(), nullable=True),
        sa.Column("dns_result", sa.JSON(), nullable=True),
        sa.Column("screenshot_path", sa.String(length=512), nullable=True),
        sa.ForeignKeyConstraint(["email_id"], ["email.email_id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["page_id"], ["reference_page.page_id"]),
        sa.PrimaryKeyConstraint("link_id"),
        **TABLE_OPTIONS,
    )

    op.create_table(
        "attachment",
        sa.Column("attachment_id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("email_id", sa.BigInteger(), nullable=False),
        sa.Column("file_name", sa.String(length=512), nullable=True),
        sa.Column("file_type", sa.String(length=127), nullable=True),
        sa.Column("sha256", sa.CHAR(length=64), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=True),
        sa.Column("is_inline_image", sa.Boolean(), server_default=sa.text("0"), nullable=False),
        sa.Column("file_path", sa.String(length=512), nullable=True),
        sa.ForeignKeyConstraint(["email_id"], ["email.email_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("attachment_id"),
        **TABLE_OPTIONS,
    )
    op.create_index("ix_attachment_sha256", "attachment", ["sha256"], unique=False)

    op.create_table(
        "threat_report",
        sa.Column("report_id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("email_id", sa.BigInteger(), nullable=False),
        sa.Column("risk_score", sa.Numeric(precision=5, scale=2), nullable=False),
        sa.Column(
            "risk_level",
            sa.Enum("low", "medium", "high", "critical", name="risk_level"),
            nullable=False,
        ),
        sa.Column("is_incomplete", sa.Boolean(), server_default=sa.text("0"), nullable=False),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
        ),
        sa.ForeignKeyConstraint(["email_id"], ["email.email_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("report_id"),
        sa.UniqueConstraint("email_id"),
        **TABLE_OPTIONS,
    )

    op.create_table(
        "analysis_result",
        sa.Column("result_id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("report_id", sa.BigInteger(), nullable=False),
        sa.Column(
            "module",
            sa.Enum("text", "link", "image", "document", name="analysis_module"),
            nullable=False,
        ),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("verdict", sa.String(length=40), nullable=True),
        sa.Column("score", sa.Numeric(precision=5, scale=4), nullable=True),
        sa.Column("evidence", sa.JSON(), nullable=True),
        sa.Column("model_version", sa.String(length=80), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
        ),
        sa.ForeignKeyConstraint(["report_id"], ["threat_report.report_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("result_id"),
        **TABLE_OPTIONS,
    )

    op.create_table(
        "explanation",
        sa.Column("explanation_id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("report_id", sa.BigInteger(), nullable=False),
        sa.Column("llm_model", sa.String(length=80), nullable=True),
        sa.Column("explanation_text", sa.Text(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
        ),
        sa.ForeignKeyConstraint(["report_id"], ["threat_report.report_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("explanation_id"),
        sa.UniqueConstraint("report_id"),
        **TABLE_OPTIONS,
    )

    op.create_table(
        "feedback",
        sa.Column("feedback_id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("report_id", sa.BigInteger(), nullable=False),
        sa.Column("analyst_id", sa.BigInteger(), nullable=False),
        sa.Column(
            "label",
            sa.Enum("correct", "false_positive", "false_negative", name="feedback_label"),
            nullable=False,
        ),
        sa.Column("comment", sa.Text(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(), server_default=sa.text("CURRENT_TIMESTAMP"), nullable=False
        ),
        sa.ForeignKeyConstraint(["analyst_id"], ["analyst.analyst_id"]),
        sa.ForeignKeyConstraint(["report_id"], ["threat_report.report_id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("feedback_id"),
        **TABLE_OPTIONS,
    )


def downgrade() -> None:
    op.drop_table("feedback")
    op.drop_table("explanation")
    op.drop_table("analysis_result")
    op.drop_table("threat_report")
    op.drop_index("ix_attachment_sha256", table_name="attachment")
    op.drop_table("attachment")
    op.drop_table("link")
    op.drop_table("sender_geo")
    op.drop_table("email")
    op.drop_table("reference_page")
    op.drop_table("analyst")
    op.drop_table("mail_account")
