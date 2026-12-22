"""add email.parse_error to record parse rejection reasons

Documented addition to the canonical schema (docs/03_database.md).

Revision ID: 0002_email_parse_error
Revises: 0001_initial
Create Date: 2026-12-23

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_email_parse_error"
down_revision: str | None = "0001_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "email",
        sa.Column("parse_error", sa.String(length=255), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("email", "parse_error")
