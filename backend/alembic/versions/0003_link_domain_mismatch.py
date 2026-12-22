"""add link.is_domain_mismatch (anchor text domain vs actual URL domain)

Documented addition to the canonical schema (docs/03_database.md).

Revision ID: 0003_link_domain_mismatch
Revises: 0002_email_parse_error
Create Date: 2026-12-23

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_link_domain_mismatch"
down_revision: str | None = "0002_email_parse_error"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "link",
        sa.Column(
            "is_domain_mismatch",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )


def downgrade() -> None:
    op.drop_column("link", "is_domain_mismatch")
