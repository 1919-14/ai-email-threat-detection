"""phase 9 ecosystem schema and admin/user role migration

Adds user ownership and Gmail token/watch fields to ``mail_account``, the
``allowed_sender`` Special Queue allowlist, ``mailbox_action_audit`` trail and
``oauth_state`` storage, and migrates the role enum from admin/analyst to
admin/user (existing analyst rows become user).

Revision ID: 0004_p9_ecosystem
Revises: 0003_link_domain_mismatch
Create Date: 2026-12-23

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_p9_ecosystem"
down_revision: str | None = "0003_link_domain_mismatch"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE_OPTIONS = {
    "mysql_charset": "utf8mb4",
    "mysql_collate": "utf8mb4_0900_ai_ci",
}


def upgrade() -> None:
    # Role enum: widen temporarily, convert analyst rows, then narrow to admin/user.
    op.execute("ALTER TABLE analyst MODIFY COLUMN role ENUM('admin','analyst','user') NOT NULL")
    op.execute("UPDATE analyst SET role='user' WHERE role='analyst'")
    op.execute("ALTER TABLE analyst MODIFY COLUMN role ENUM('admin','user') NOT NULL")

    op.add_column("mail_account", sa.Column("owner_user_id", sa.BigInteger(), nullable=True))
    op.add_column("mail_account", sa.Column("gmail_account_id", sa.String(128), nullable=True))
    op.add_column("mail_account", sa.Column("access_token_encrypted", sa.Text(), nullable=True))
    op.add_column("mail_account", sa.Column("refresh_token_encrypted", sa.Text(), nullable=True))
    op.add_column("mail_account", sa.Column("granted_scopes", sa.Text(), nullable=True))
    op.add_column("mail_account", sa.Column("token_expires_at", sa.DateTime(), nullable=True))
    op.add_column("mail_account", sa.Column("watch_expires_at", sa.DateTime(), nullable=True))
    op.add_column("mail_account", sa.Column("history_cursor", sa.String(64), nullable=True))
    op.add_column(
        "mail_account",
        sa.Column("sync_status", sa.String(20), nullable=False, server_default="idle"),
    )
    op.add_column("mail_account", sa.Column("last_error", sa.String(500), nullable=True))
    op.create_foreign_key(
        "fk_mail_account_owner_user",
        "mail_account",
        "analyst",
        ["owner_user_id"],
        ["analyst_id"],
        ondelete="SET NULL",
    )
    op.create_unique_constraint(
        "uq_mail_account_gmail_account_id", "mail_account", ["gmail_account_id"]
    )
    op.create_index("ix_mail_account_owner_user_id", "mail_account", ["owner_user_id"])

    op.create_table(
        "allowed_sender",
        sa.Column("allowed_id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.BigInteger(), nullable=False),
        sa.Column("kind", sa.Enum("email", "domain", name="allowed_sender_kind"), nullable=False),
        sa.Column("value", sa.String(320), nullable=False),
        sa.Column("note", sa.String(500), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["analyst.analyst_id"],
            name="fk_allowed_sender_user",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("allowed_id"),
        sa.UniqueConstraint("user_id", "kind", "value", name="uq_allowed_sender_user_kind_value"),
        **TABLE_OPTIONS,
    )
    op.create_index("ix_allowed_sender_user_id", "allowed_sender", ["user_id"])

    op.create_table(
        "mailbox_action_audit",
        sa.Column("audit_id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.BigInteger(), nullable=True),
        sa.Column("account_id", sa.BigInteger(), nullable=True),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("message_id", sa.String(512), nullable=True),
        sa.Column("labels_before", sa.JSON(), nullable=True),
        sa.Column("labels_after", sa.JSON(), nullable=True),
        sa.Column("result", sa.String(32), nullable=False, server_default="ok"),
        sa.Column("detail", sa.String(500), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["analyst.analyst_id"],
            name="fk_mailbox_action_audit_user",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["account_id"],
            ["mail_account.account_id"],
            name="fk_mailbox_action_audit_account",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("audit_id"),
        **TABLE_OPTIONS,
    )
    op.create_index("ix_mailbox_action_audit_user_id", "mailbox_action_audit", ["user_id"])
    op.create_index("ix_mailbox_action_audit_account_id", "mailbox_action_audit", ["account_id"])
    op.create_index("ix_mailbox_action_audit_action", "mailbox_action_audit", ["action"])
    op.create_index("ix_mailbox_action_audit_created_at", "mailbox_action_audit", ["created_at"])

    op.create_table(
        "oauth_state",
        sa.Column("state_hash", sa.CHAR(64), nullable=False),
        sa.Column("provider", sa.String(20), nullable=False, server_default="google"),
        sa.Column("purpose", sa.String(20), nullable=False, server_default="login"),
        sa.Column("user_id", sa.BigInteger(), nullable=True),
        sa.Column("code_verifier_encrypted", sa.Text(), nullable=True),
        sa.Column("next_path", sa.String(512), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["analyst.analyst_id"],
            name="fk_oauth_state_user",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("state_hash"),
        **TABLE_OPTIONS,
    )
    op.create_index("ix_oauth_state_expires_at", "oauth_state", ["expires_at"])


def downgrade() -> None:
    # Dropping the table removes its indexes; MySQL refuses to drop an index
    # that backs a foreign key before the FK/table itself is gone.
    op.drop_table("oauth_state")
    op.drop_table("mailbox_action_audit")
    op.drop_table("allowed_sender")

    op.drop_constraint("uq_mail_account_gmail_account_id", "mail_account", type_="unique")
    op.drop_constraint("fk_mail_account_owner_user", "mail_account", type_="foreignkey")
    op.drop_index("ix_mail_account_owner_user_id", table_name="mail_account")
    for column in (
        "last_error",
        "sync_status",
        "history_cursor",
        "watch_expires_at",
        "token_expires_at",
        "granted_scopes",
        "refresh_token_encrypted",
        "access_token_encrypted",
        "gmail_account_id",
        "owner_user_id",
    ):
        op.drop_column("mail_account", column)

    op.execute("ALTER TABLE analyst MODIFY COLUMN role ENUM('admin','analyst','user') NOT NULL")
    op.execute("UPDATE analyst SET role='analyst' WHERE role='user'")
    op.execute("ALTER TABLE analyst MODIFY COLUMN role ENUM('admin','analyst') NOT NULL")
