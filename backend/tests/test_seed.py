from __future__ import annotations

import logging
from collections.abc import Iterator

import pytest
from app.core.config import get_settings
from app.core.security import hash_password, verify_password
from app.db import seed
from app.db.models import Analyst
from sqlalchemy import select
from sqlalchemy.orm import Session


class _RecordHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@pytest.fixture
def seed_logs() -> Iterator[tuple[_RecordHandler, logging.Logger]]:
    logger = logging.getLogger("app.db.seed")
    handler = _RecordHandler()
    logger.addHandler(handler)
    try:
        yield handler, logger
    finally:
        logger.removeHandler(handler)


def _log_text(handler: _RecordHandler) -> str:
    parts: list[str] = []
    for record in handler.records:
        parts.append(record.getMessage())
        for key, value in record.__dict__.items():
            if key.startswith("_") or key in {"args", "msg", "exc_info", "exc_text", "stack_info"}:
                continue
            parts.append(f"{key}={value}")
    return " ".join(parts)


def _set_admin_env(monkeypatch: pytest.MonkeyPatch, email: str, password: str) -> None:
    monkeypatch.setenv("ADMIN_EMAIL", email)
    monkeypatch.setenv("ADMIN_PASSWORD", password)
    get_settings.cache_clear()


def test_seed_admin_creates_then_is_idempotent(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    seed_logs: tuple[_RecordHandler, logging.Logger],
) -> None:
    handler, logger = seed_logs
    logger.setLevel(logging.INFO)
    _set_admin_env(monkeypatch, "Seed.Admin@Example.com", "seed-test-password-123")
    try:
        assert seed.seed_admin(db_session) == "created"
        assert seed.seed_admin(db_session) == "exists"
    finally:
        get_settings.cache_clear()

    admins = db_session.scalars(
        select(Analyst).where(Analyst.email == "seed.admin@example.com")
    ).all()
    assert len(admins) == 1
    admin = admins[0]
    assert admin.role == "admin"
    assert admin.name == "Administrator"
    assert admin.password_hash.startswith("$argon2id$")
    assert verify_password("seed-test-password-123", admin.password_hash)

    messages = [record.getMessage() for record in handler.records]
    assert "admin_seeded" in messages
    assert "admin_seed_exists" in messages
    assert "seed-test-password-123" not in _log_text(handler)
    assert admin.password_hash not in _log_text(handler)


def test_seed_admin_skips_when_env_missing(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    seed_logs: tuple[_RecordHandler, logging.Logger],
) -> None:
    handler, logger = seed_logs
    logger.setLevel(logging.INFO)
    _set_admin_env(monkeypatch, "", "")
    try:
        assert seed.seed_admin(db_session) == "skipped"
        assert seed.seed_admin(db_session) == "skipped"
    finally:
        get_settings.cache_clear()

    assert db_session.scalars(select(Analyst)).all() == []
    messages = [record.getMessage() for record in handler.records]
    assert messages.count("admin_seed_skipped") == 2


def test_seed_admin_promotes_existing_analyst(
    db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    existing = Analyst(
        name="Existing Person",
        email="promote@example.com",
        role="analyst",
        password_hash=hash_password("existing-password"),
    )
    db_session.add(existing)
    db_session.flush()
    _set_admin_env(monkeypatch, "promote@example.com", "new-seed-password")
    try:
        assert seed.seed_admin(db_session) == "promoted"
        assert seed.seed_admin(db_session) == "exists"
    finally:
        get_settings.cache_clear()

    refreshed = db_session.get(Analyst, existing.analyst_id)
    assert refreshed is not None
    assert refreshed.role == "admin"
    assert verify_password("existing-password", refreshed.password_hash)
    assert len(db_session.scalars(select(Analyst)).all()) == 1


def test_seed_main_prints_status_only(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(seed, "seed_admin", lambda: "created")

    assert seed.main() == 0
    captured = capsys.readouterr()

    assert captured.out.strip() == "admin seed: created"
    assert captured.err == ""
