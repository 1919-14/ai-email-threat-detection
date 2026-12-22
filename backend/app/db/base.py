"""Engine and session management for MySQL 8.4 via SQLAlchemy 2."""

from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings

_engine: Engine | None = None
_engine_url: str | None = None
_session_factory: sessionmaker[Session] | None = None


def get_engine() -> Engine:
    """Return a lazily created engine for the configured DATABASE_URL.

    Re-creates the engine if the configured URL changed (useful for tests).
    """
    global _engine, _engine_url, _session_factory
    url = get_settings().effective_database_url
    if _engine is None or _engine_url != url:
        _engine = create_engine(url, pool_pre_ping=True, pool_recycle=1800)
        _engine_url = url
        _session_factory = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    """Return the session factory bound to the current engine."""
    get_engine()
    assert _session_factory is not None
    return _session_factory


def reset_engine() -> None:
    """Dispose the cached engine. Intended for tests and shutdown hooks."""
    global _engine, _engine_url, _session_factory
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _engine_url = None
    _session_factory = None


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency that yields a database session and always closes it."""
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()
