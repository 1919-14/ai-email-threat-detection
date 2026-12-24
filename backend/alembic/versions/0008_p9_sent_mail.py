"""Sent mailbox copy support: email.recipients and Sent folder display

Revision ID: 0008_p9_sent_mail
Revises: 0007_p9_read_state
Create Date: 2026-12-24

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_p9_sent_mail"
down_revision: str | None = "0007_p9_read_state"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("email", sa.Column("recipients", sa.String(2048), nullable=True))


def downgrade() -> None:
    op.drop_column("email", "recipients")
