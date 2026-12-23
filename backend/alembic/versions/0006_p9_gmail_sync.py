"""Gmail sync metadata, label cache and Pub/Sub push event dedupe

Revision ID: 0006_p9_gmail_sync
Revises: 0005_p9_google_identity
Create Date: 2026-12-23

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_p9_gmail_sync"
down_revision: str | None = "0005_p9_google_identity"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE_OPTIONS = {
    "mysql_charset": "utf8mb4",
    "mysql_collate": "utf8mb4_0900_ai_ci",
}


def upgrade() -> None:
    op.add_column("email", sa.Column("gmail_message_id", sa.String(128), nullable=True))
    op.add_column("email", sa.Column("gmail_thread_id", sa.String(128), nullable=True))
    op.add_column("email", sa.Column("gmail_label_ids", sa.JSON(), nullable=True))
    op.add_column(
        "email",
        sa.Column("folder", sa.String(32), nullable=False, server_default="inbox"),
    )
    op.create_unique_constraint(
        "uq_email_account_gmail_message", "email", ["account_id", "gmail_message_id"]
    )
    op.create_index("ix_email_folder", "email", ["folder"])

    op.create_table(
        "gmail_label",
        sa.Column("label_cache_id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("account_id", sa.BigInteger(), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("gmail_label_id", sa.String(255), nullable=False),
        sa.Column("kind", sa.String(20), nullable=False, server_default="system"),
        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.ForeignKeyConstraint(
            ["account_id"],
            ["mail_account.account_id"],
            name="fk_gmail_label_account",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("label_cache_id"),
        sa.UniqueConstraint("account_id", "name", name="uq_gmail_label_account_name"),
        **TABLE_OPTIONS,
    )
    op.create_index("ix_gmail_label_account_id", "gmail_label", ["account_id"])

    op.create_table(
        "gmail_push_event",
        sa.Column("message_id", sa.String(255), nullable=False),
        sa.Column("account_id", sa.BigInteger(), nullable=True),
        sa.Column("history_id", sa.String(64), nullable=True),
        sa.Column(
            "received_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.ForeignKeyConstraint(
            ["account_id"],
            ["mail_account.account_id"],
            name="fk_gmail_push_event_account",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("message_id"),
        **TABLE_OPTIONS,
    )
    op.create_index("ix_gmail_push_event_account_id", "gmail_push_event", ["account_id"])


def downgrade() -> None:
    op.drop_table("gmail_push_event")
    op.drop_table("gmail_label")
    op.drop_index("ix_email_folder", table_name="email")
    op.drop_constraint("uq_email_account_gmail_message", "email", type_="unique")
    op.drop_column("email", "folder")
    op.drop_column("email", "gmail_label_ids")
    op.drop_column("email", "gmail_thread_id")
    op.drop_column("email", "gmail_message_id")
