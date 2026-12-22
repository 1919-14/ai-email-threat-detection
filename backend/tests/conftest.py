from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from app.core.config import get_settings
from app.db.base import get_db
from app.main import app
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

BACKEND_DIR = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True, scope="session")
def _test_env() -> Iterator[None]:
    """Deterministic dummy secrets for tests; never used in production."""
    os.environ.setdefault("JWT_SECRET", "test-jwt-secret-not-for-production")
    os.environ.setdefault("ADMIN_EMAIL", "admin@example.com")
    os.environ.setdefault("ADMIN_PASSWORD", "test-admin-password")
    os.environ.setdefault("FERNET_KEY", Fernet.generate_key().decode("ascii"))
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def client() -> Iterator[TestClient]:
    get_settings.cache_clear()
    with TestClient(app) as test_client:
        yield test_client
    get_settings.cache_clear()


@pytest.fixture
def api_client(db_session: Session) -> Iterator[TestClient]:
    """TestClient whose get_db dependency yields the rolled-back test session."""
    get_settings.cache_clear()

    def _override_get_db() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
        get_settings.cache_clear()


@pytest.fixture(scope="session")
def db_url() -> str:
    """MySQL URL for database tests; skips when no database is reachable."""
    url = os.environ.get("DATABASE_URL", "")
    if not url:
        pytest.skip("DATABASE_URL is not set; skipping MySQL tests")
    engine = create_engine(url)
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except OperationalError as exc:
        pytest.skip(f"MySQL is not reachable; skipping MySQL tests: {exc}")
    finally:
        engine.dispose()
    return url


@pytest.fixture(scope="session")
def alembic_config(db_url: str) -> Config:
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    config.set_main_option("prepend_sys_path", str(BACKEND_DIR))
    config.set_main_option("sqlalchemy.url", db_url.replace("%", "%%"))
    return config


@pytest.fixture(scope="session")
def migrated_db(alembic_config: Config) -> Config:
    command.upgrade(alembic_config, "head")
    return alembic_config


@pytest.fixture
def db_session(migrated_db: Config, db_url: str) -> Iterator[Session]:
    """Session inside an outer transaction with savepoints, rolled back per test."""
    engine = create_engine(db_url, pool_pre_ping=True)
    connection = engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()
        engine.dispose()
