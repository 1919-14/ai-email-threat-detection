"""Gmail sync progress fields for the persistent sync loading bar

Revision ID: 0009_p9_sync_progress
Revises: 0008_p9_sent_mail
Create Date: 2026-12-24

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009_p9_sync_progress"
down_revision: str | None = "0008_p9_sent_mail"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("mail_account", sa.Column("sync_total", sa.Integer(), nullable=True))
    op.add_column("mail_account", sa.Column("sync_processed", sa.Integer(), nullable=True))
    op.add_column("mail_account", sa.Column("sync_started_at", sa.DateTime(), nullable=True))
    op.add_column("mail_account", sa.Column("sync_phase", sa.String(length=20), nullable=True))
    op.add_column("mail_account", sa.Column("analysis_total", sa.Integer(), nullable=True))
    op.add_column("mail_account", sa.Column("analysis_processed", sa.Integer(), nullable=True))


def downgrade() -> None:
    op.drop_column("mail_account", "analysis_processed")
    op.drop_column("mail_account", "analysis_total")
    op.drop_column("mail_account", "sync_phase")
    op.drop_column("mail_account", "sync_started_at")
    op.drop_column("mail_account", "sync_processed")
    op.drop_column("mail_account", "sync_total")
