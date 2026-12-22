"""Alembic environment.

The database URL is taken from (in order): an explicitly configured
``sqlalchemy.url`` on the Alembic config (used by tests), otherwise the
application settings (``DATABASE_URL`` or the ``MYSQL_*`` values).
"""

from __future__ import annotations

import sys
from logging.config import fileConfig

from alembic import context
from app.core.config import get_settings
from app.db.models import Base
from sqlalchemy import create_engine, pool

config = context.config

# Configure Alembic CLI logging, but leave the application/test logging untouched
# when migrations are invoked in-process (e.g. from pytest fixtures).
if config.config_file_name is not None and "pytest" not in sys.modules:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata


def _database_url() -> str:
    configured = config.get_main_option("sqlalchemy.url")
    if configured:
        return configured
    return get_settings().effective_database_url


def run_migrations_offline() -> None:
    """Emit SQL statements without connecting (``alembic upgrade --sql``)."""
    url = _database_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = create_engine(_database_url(), poolclass=pool.NullPool)
    try:
        with connectable.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                compare_type=True,
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
