"""Celery tasks: mailbox sync, parse/extract and the beat fan-out."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.base import get_session_factory
from app.db.models import Email, MailAccount
from app.extraction.service import parse_and_extract_email
from app.ingest.sync import sync_account
from app.workers.celery_app import celery_app

logger = logging.getLogger(__name__)


@contextmanager
def session_scope() -> Iterator[Session]:
    """Transactional session for worker tasks; commits on success, rolls back on error."""
    session = get_session_factory()()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def enqueue_account_sync(account_id: int) -> None:
    """Publish a per-account sync task without blocking retries on a down broker."""
    sync_account_task.apply_async(args=[account_id], retry=False)


def sync_account_with_session(session: Session, account_id: int) -> dict[str, Any]:
    account = session.get(MailAccount, account_id)
    if account is None:
        return {"account_id": account_id, "status": "not_found"}
    return dict(sync_account(session, account).as_dict())


def parse_email_with_session(session: Session, email_id: int) -> dict[str, Any]:
    email_row = session.get(Email, email_id)
    if email_row is None:
        return {"email_id": email_id, "status": "not_found"}
    outcome = parse_and_extract_email(session, email_row)
    return {"email_id": email_id, "status": outcome.status, "error": outcome.error}


def active_account_ids(session: Session) -> list[int]:
    rows = session.scalars(
        select(MailAccount.account_id)
        .where(MailAccount.status == "active")
        .order_by(MailAccount.account_id)
    ).all()
    return [int(account_id) for account_id in rows]


@celery_app.task(name="app.workers.tasks.ping")
def ping() -> str:
    return "pong"


@celery_app.task(name="app.workers.tasks.sync_account")
def sync_account_task(account_id: int) -> dict[str, Any]:
    try:
        with session_scope() as session:
            return sync_account_with_session(session, account_id)
    except Exception as exc:
        logger.error(
            "account_sync_failed",
            extra={"account_id": account_id, "error_type": type(exc).__name__},
        )
        return {"account_id": account_id, "status": "error", "error": type(exc).__name__}


@celery_app.task(name="app.workers.tasks.parse_email")
def parse_email_task(email_id: int) -> dict[str, Any]:
    try:
        with session_scope() as session:
            return parse_email_with_session(session, email_id)
    except Exception as exc:
        logger.error(
            "email_parse_task_failed",
            extra={"email_id": email_id, "error_type": type(exc).__name__},
        )
        return {"email_id": email_id, "status": "error", "error": type(exc).__name__}


@celery_app.task(name="app.workers.tasks.sync_all_accounts")
def sync_all_accounts() -> dict[str, int]:
    with session_scope() as session:
        account_ids = active_account_ids(session)
    queued = 0
    for account_id in account_ids:
        try:
            enqueue_account_sync(account_id)
            queued += 1
        except Exception as exc:
            logger.error(
                "sync_enqueue_failed",
                extra={"account_id": account_id, "error_type": type(exc).__name__},
            )
    logger.info("mailbox_sync_fanout", extra={"accounts": len(account_ids), "queued": queued})
    return {"accounts": len(account_ids), "queued": queued}
