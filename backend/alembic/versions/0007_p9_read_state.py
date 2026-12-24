"""Per-email read/unread state for inbox unread counts and filters

Revision ID: 0007_p9_read_state
Revises: 0006_p9_gmail_sync
Create Date: 2026-12-24

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_p9_read_state"
down_revision: str | None = "0006_p9_gmail_sync"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "email",
        sa.Column("is_read", sa.Boolean(), nullable=False, server_default=sa.text("0")),
    )
    op.add_column("email", sa.Column("read_at", sa.DateTime(), nullable=True))
    op.create_index("ix_email_is_read", "email", ["is_read"])


def downgrade() -> None:
    op.drop_index("ix_email_is_read", table_name="email")
    op.drop_column("email", "read_at")
    op.drop_column("email", "is_read")
