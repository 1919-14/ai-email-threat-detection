"""Celery tasks: mailbox sync, parse/extract, analyzer fan-out and report finalize."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from celery import chord, group
from celery.canvas import Signature
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analyzers.base import failed_verdict
from app.core.config import get_settings
from app.db.base import get_session_factory
from app.db.models import Email, MailAccount
from app.extraction.service import parse_and_extract_email
from app.ingest.sync import sync_account
from app.reports.pipeline import (
    PIPELINE_MODEL_VERSION,
    analyze_module_with_session,
    finalize_report_with_session,
    prepare_analysis_with_session,
)
from app.schemas.verdict import VERDICT_MODULES, ModuleName
from app.workers.celery_app import celery_app

logger = logging.getLogger(__name__)
settings = get_settings()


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


def enqueue_email_analysis(email_id: int) -> None:
    """Publish the analysis entry task (which fans out the four analyzers)."""
    analyze_email_task.apply_async(args=[email_id], retry=False)


def enqueue_gmail_incremental_sync(account_id: int, history_id: str) -> None:
    gmail_sync_task.apply_async(args=[account_id, history_id], retry=False)


def enqueue_gmail_sync(account_id: int, history_id: str | None = None) -> None:
    gmail_sync_task.apply_async(args=[account_id, history_id], retry=False)


def sync_gmail_account_with_session(
    session: Session, account_id: int, history_id: str | None = None
) -> dict[str, Any]:
    account = session.get(MailAccount, account_id)
    if account is None:
        return {"account_id": account_id, "status": "not_found"}
    from app.gmail.sync import GmailSyncError, GmailSyncService

    try:
        return GmailSyncService(session).sync_account(account, history_id=history_id).as_dict()
    except GmailSyncError as exc:
        logger.error(
            "gmail_account_sync_failed",
            extra={"account_id": account_id, "reason": exc.reason},
        )
        return {"account_id": account_id, "status": "error", "error": exc.reason}


def sync_account_with_session(session: Session, account_id: int) -> dict[str, Any]:
    account = session.get(MailAccount, account_id)
    if account is None:
        return {"account_id": account_id, "status": "not_found"}
    if (account.provider or "").lower() == "gmail" and account.refresh_token_encrypted:
        return sync_gmail_account_with_session(session, account_id)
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


def failed_verdict_payload(module: str, code: str, detail: str) -> dict[str, Any]:
    if module not in VERDICT_MODULES:
        raise ValueError(f"Unknown analyzer module: {module!r}")
    module_name: ModuleName = module
    return failed_verdict(
        module_name, code, detail, model_version=PIPELINE_MODEL_VERSION
    ).model_dump(mode="json")


def build_analysis_canvas(email_id: int) -> Signature:
    """Celery chord: 4 analyzer tasks in parallel -> finalize/score/persist callback."""
    header = group(*(analyze_module_task.s(email_id, module) for module in VERDICT_MODULES))
    return chord(header, finalize_report_task.s(email_id))


def _mark_email_failed(email_id: int) -> None:
    try:
        with session_scope() as session:
            email_row = session.get(Email, email_id)
            if email_row is not None:
                email_row.status = "failed"
                session.flush()
    except Exception as exc:
        logger.error(
            "email_mark_failed_error",
            extra={"email_id": email_id, "error_type": type(exc).__name__},
        )


def _revert_analyzing(email_id: int) -> None:
    """When publishing the canvas fails, do not leave the email stuck in analyzing."""
    try:
        with session_scope() as session:
            email_row = session.get(Email, email_id)
            if email_row is not None and email_row.status == "analyzing":
                email_row.status = "failed" if email_row.parse_error else "parsed"
                session.flush()
    except Exception as exc:
        logger.error(
            "email_revert_analyzing_error",
            extra={"email_id": email_id, "error_type": type(exc).__name__},
        )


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


@celery_app.task(name="app.workers.tasks.gmail_sync")
def gmail_sync_task(account_id: int, history_id: str | None = None) -> dict[str, Any]:
    try:
        with session_scope() as session:
            return sync_gmail_account_with_session(session, account_id, history_id)
    except Exception as exc:
        logger.error(
            "gmail_sync_task_failed",
            extra={"account_id": account_id, "error_type": type(exc).__name__},
        )
        return {"account_id": account_id, "status": "error", "error": type(exc).__name__}


@celery_app.task(name="app.workers.tasks.renew_gmail_watches")
def renew_gmail_watches_task() -> dict[str, Any]:
    try:
        with session_scope() as session:
            from app.gmail.sync import GmailSyncService

            return GmailSyncService(session).renew_expiring_watches().as_dict()
    except Exception as exc:
        logger.error("gmail_watch_renewal_task_failed", extra={"error_type": type(exc).__name__})
        return {"checked": 0, "renewed": 0, "failed": 0, "error": type(exc).__name__}


@celery_app.task(name="app.workers.tasks.parse_email")
def parse_email_task(email_id: int) -> dict[str, Any]:
    try:
        with session_scope() as session:
            result = parse_email_with_session(session, email_id)
    except Exception as exc:
        logger.error(
            "email_parse_task_failed",
            extra={"email_id": email_id, "error_type": type(exc).__name__},
        )
        return {"email_id": email_id, "status": "error", "error": type(exc).__name__}
    if result.get("status") == "parsed":
        try:
            enqueue_email_analysis(email_id)
        except Exception as exc:
            logger.error(
                "analysis_enqueue_failed",
                extra={"email_id": email_id, "error_type": type(exc).__name__},
            )
    return result


@celery_app.task(name="app.workers.tasks.analyze_email")
def analyze_email_task(email_id: int) -> dict[str, Any]:
    """Entry point after parse: prepare the email and fan out the analyzer chord."""
    try:
        with session_scope() as session:
            prepared = prepare_analysis_with_session(session, email_id)
    except Exception as exc:
        logger.error(
            "email_analysis_prepare_failed",
            extra={"email_id": email_id, "error_type": type(exc).__name__},
        )
        _mark_email_failed(email_id)
        return {"email_id": email_id, "status": "error", "error": type(exc).__name__}
    if prepared.get("status") != "analyzing":
        return prepared
    try:
        build_analysis_canvas(email_id).apply_async()
    except Exception as exc:
        logger.error(
            "analysis_enqueue_failed",
            extra={"email_id": email_id, "error_type": type(exc).__name__},
        )
        _revert_analyzing(email_id)
        return {"email_id": email_id, "status": "error", "error": type(exc).__name__}
    return prepared


@celery_app.task(
    bind=True,
    name="app.workers.tasks.analyze_module",
    max_retries=max(0, settings.analyzer_max_retries),
    soft_time_limit=settings.analyzer_timeout_seconds,
    time_limit=settings.analyzer_timeout_seconds + 5,
)
def analyze_module_task(self: Any, email_id: int, module: str) -> dict[str, Any]:
    """Run one analyzer; timeouts/crashes become a ``failed`` verdict payload."""
    try:
        with session_scope() as session:
            return analyze_module_with_session(session, email_id, module)
    except SoftTimeLimitExceeded:
        logger.warning(
            "analyzer_timeout",
            extra={"email_id": email_id, "analyzer_module": module},
        )
        return failed_verdict_payload(
            module,
            "analyzer_timeout",
            f"Analyzer exceeded {settings.analyzer_timeout_seconds}s",
        )
    except Exception as exc:
        retries = int(getattr(self.request, "retries", 0))
        max_retries = int(getattr(self, "max_retries", 0) or 0)
        if retries < max_retries:
            raise self.retry(exc=exc, countdown=min(2**retries, 10)) from exc
        logger.error(
            "analyzer_task_failed",
            extra={
                "email_id": email_id,
                "analyzer_module": module,
                "error_type": type(exc).__name__,
            },
        )
        return failed_verdict_payload(
            module,
            "analyzer_error",
            f"Analyzer task failed after retries: {type(exc).__name__}",
        )


@celery_app.task(name="app.workers.tasks.finalize_report")
def finalize_report_task(results: Any, email_id: int) -> dict[str, Any]:
    """Chord callback: validate results, score and persist the report."""
    try:
        with session_scope() as session:
            return finalize_report_with_session(session, email_id, results)
    except Exception as exc:
        logger.error(
            "report_finalize_failed",
            extra={"email_id": email_id, "error_type": type(exc).__name__},
        )
        _mark_email_failed(email_id)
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
