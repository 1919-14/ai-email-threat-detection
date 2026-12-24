"""Remote HTML image references extracted from email HTML (for lazy rendering/analysis)

Revision ID: 0010_p9_remote_images
Revises: 0009_p9_sync_progress
Create Date: 2026-12-25

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0010_p9_remote_images"
down_revision: str | None = "0009_p9_sync_progress"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("email", sa.Column("remote_images", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("email", "remote_images")
