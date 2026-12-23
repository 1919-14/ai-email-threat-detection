"""add analyst.google_sub for Google OAuth account linking

Revision ID: 0005_p9_google_identity
Revises: 0004_p9_ecosystem
Create Date: 2026-12-23

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_p9_google_identity"
down_revision: str | None = "0004_p9_ecosystem"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("analyst", sa.Column("google_sub", sa.String(length=255), nullable=True))
    op.create_unique_constraint("uq_analyst_google_sub", "analyst", ["google_sub"])


def downgrade() -> None:
    op.drop_constraint("uq_analyst_google_sub", "analyst", type_="unique")
    op.drop_column("analyst", "google_sub")
