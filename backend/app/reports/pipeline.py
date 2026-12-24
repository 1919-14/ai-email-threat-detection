"""Analyze -> score -> persist orchestration helpers.

The Celery tasks in ``app.workers.tasks`` are thin wrappers around these
session-scoped functions so the whole pipeline can also run synchronously in
tests or a management command. Every stage is idempotent: re-running an email
updates its single report and replaces the four analysis result rows.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.allowlist.service import find_matching_allowlist, trusted_verdicts
from app.analyzers import create_analyzer
from app.analyzers.base import Analyzer, failed_verdict
from app.analyzers.context import load_email_context
from app.db.models import Email, MailAccount
from app.extraction.service import parse_and_extract_email
from app.reports.service import persist_report
from app.schemas.verdict import VERDICT_MODULES, ModuleName, Verdict
from app.scoring.risk import RiskScorer

logger = logging.getLogger(__name__)

PIPELINE_MODEL_VERSION = "pipeline-v0"


def _failed_verdicts(code: str, detail: str) -> dict[str, Verdict]:
    return {
        module: failed_verdict(module, code, detail, model_version=PIPELINE_MODEL_VERSION)
        for module in VERDICT_MODULES
    }


def _summary_dict(
    email_id: int,
    status: str,
    report_id: int | None,
    *,
    risk_score: float | None = None,
    risk_level: str | None = None,
    is_incomplete: bool | None = None,
) -> dict[str, Any]:
    return {
        "email_id": email_id,
        "status": status,
        "report_id": report_id,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "is_incomplete": is_incomplete,
    }


def _record_failed_report(
    session: Session,
    email_row: Email,
    code: str,
    detail: str,
) -> dict[str, Any]:
    """Persist an INCOMPLETE report for an email that could not be parsed."""
    verdicts = _failed_verdicts(code, detail)
    score = RiskScorer().score(verdicts)
    report = persist_report(session, email_row, verdicts, score)
    email_row.status = "failed"
    session.flush()
    logger.warning(
        "email_analysis_failed",
        extra={
            "email_id": email_row.email_id,
            "report_id": report.report_id,
            "reason_code": code,
        },
    )
    return _summary_dict(
        email_row.email_id,
        "failed",
        report.report_id,
        risk_score=float(score.risk_score),
        risk_level=score.risk_level,
        is_incomplete=score.is_incomplete,
    )


def prepare_analysis_with_session(session: Session, email_id: int) -> dict[str, Any]:
    """Parse (if needed) and mark the email ``analyzing``; or store a failure report."""
    email_row = session.get(Email, email_id)
    if email_row is None:
        return _summary_dict(email_id, "not_found", None)

    if email_row.status == "fetched":
        outcome = parse_and_extract_email(session, email_row)
        if outcome.status == "failed":
            detail = email_row.parse_error or outcome.error or "unknown error"
            return _record_failed_report(
                session, email_row, "email_parse_failed", f"Email could not be parsed: {detail}"
            )
    elif email_row.status == "failed" or email_row.parse_error:
        detail = email_row.parse_error or "unknown error"
        return _record_failed_report(
            session, email_row, "email_parse_failed", f"Email could not be parsed: {detail}"
        )

    account = session.get(MailAccount, email_row.account_id)
    owner_user_id = account.owner_user_id if account is not None else None
    if owner_user_id is not None:
        matched = find_matching_allowlist(session, user_id=owner_user_id, sender=email_row.sender)
        if matched is not None:
            return _record_trusted_report(session, email_row, matched, owner_user_id)

    email_row.status = "analyzing"
    session.flush()
    return _summary_dict(email_id, "analyzing", None)


def _record_trusted_report(
    session: Session,
    email_row: Email,
    matched: Any,
    owner_user_id: int,
) -> dict[str, Any]:
    """Pre-inference bypass: trusted sender gets risk 0 + Special Queue without analyzers."""
    verdicts = trusted_verdicts(matched)
    score = RiskScorer().score(verdicts)
    report = persist_report(session, email_row, verdicts, score)
    email_row.status = "done"
    session.flush()
    try:
        from app.gmail.routing import (
            FOLDER_SPECIAL_QUEUE,
            RoutingActionError,
            apply_folder,
        )

        try:
            apply_folder(
                session,
                email_row,
                FOLDER_SPECIAL_QUEUE,
                actor_user_id=owner_user_id,
                action="route_special_queue",
            )
        except RoutingActionError as exc:
            email_row.folder = FOLDER_SPECIAL_QUEUE
            session.flush()
            logger.warning(
                "trusted_sender_label_sync_failed",
                extra={"email_id": email_row.email_id, "reason": exc.reason},
            )
    except Exception as exc:
        logger.warning(
            "trusted_sender_routing_failed",
            extra={"email_id": email_row.email_id, "error_type": type(exc).__name__},
        )
    logger.info(
        "email_analyzed_trusted_sender",
        extra={
            "email_id": email_row.email_id,
            "report_id": report.report_id,
            "allowlist_kind": getattr(matched, "kind", None),
        },
    )
    return _summary_dict(
        email_row.email_id,
        "done",
        report.report_id,
        risk_score=float(score.risk_score),
        risk_level=score.risk_level,
        is_incomplete=score.is_incomplete,
    )


def analyze_module_with_session(
    session: Session,
    email_id: int,
    module: str,
    *,
    analyzer: Analyzer | None = None,
) -> dict[str, Any]:
    """Run one analyzer for ``email_id`` and return a JSON-safe verdict payload."""
    if module not in VERDICT_MODULES:
        raise ValueError(f"Unknown analyzer module: {module!r}")
    module_name: ModuleName = module

    email_row = session.get(Email, email_id)
    if email_row is None:
        return failed_verdict(
            module_name,
            "email_not_found",
            "Email row was not found",
            model_version=PIPELINE_MODEL_VERSION,
        ).model_dump(mode="json")
    if email_row.status == "fetched":
        return failed_verdict(
            module_name,
            "email_not_parsed",
            "Email has not been parsed yet",
            model_version=PIPELINE_MODEL_VERSION,
        ).model_dump(mode="json")
    if email_row.status == "failed" or email_row.parse_error:
        return failed_verdict(
            module_name,
            "email_parse_failed",
            f"Email could not be parsed: {email_row.parse_error or 'unknown error'}",
            model_version=PIPELINE_MODEL_VERSION,
        ).model_dump(mode="json")

    instance = analyzer if analyzer is not None else create_analyzer(module)
    if instance.module != module:
        raise ValueError(f"Analyzer module mismatch: expected {module!r}, got {instance.module!r}")
    context = load_email_context(session, email_row)
    verdict = instance.run(context)
    return verdict.model_dump(mode="json")


def _coerce_verdict(module: str, payload: Any) -> Verdict:
    module_name: ModuleName = module  # type: ignore[assignment]
    verdict: Verdict | None = None
    if isinstance(payload, Verdict):
        verdict = payload
    elif isinstance(payload, Mapping):
        try:
            verdict = Verdict.model_validate(dict(payload))
        except ValidationError:
            verdict = None
    if verdict is None:
        return failed_verdict(
            module_name,
            "invalid_module_result",
            f"Analyzer result for {module} could not be read",
            model_version=PIPELINE_MODEL_VERSION,
        )
    if verdict.module != module:
        return failed_verdict(
            module_name,
            "invalid_module_result",
            f"Expected a {module} result, got {verdict.module}",
            model_version=PIPELINE_MODEL_VERSION,
        )
    return verdict


def finalize_report_with_session(
    session: Session,
    email_id: int,
    verdict_payloads: Any,
) -> dict[str, Any]:
    """Validate the four analyzer payloads, score them and persist the report."""
    email_row = session.get(Email, email_id)
    if email_row is None:
        return _summary_dict(email_id, "not_found", None)

    payload_list: list[Any] = list(verdict_payloads or [])
    by_module: dict[str, Any] = {}
    for item in payload_list:
        key: Any = None
        if isinstance(item, Mapping):
            key = item.get("module")
        elif isinstance(item, Verdict):
            key = item.module
        if isinstance(key, str) and key in VERDICT_MODULES and key not in by_module:
            by_module[key] = item

    verdicts: dict[str, Verdict] = {}
    for index, module in enumerate(VERDICT_MODULES):
        module_name: ModuleName = module
        payload = by_module.get(module)
        if payload is None and index < len(payload_list):
            candidate = payload_list[index]
            candidate_key: Any = None
            if isinstance(candidate, Mapping):
                candidate_key = candidate.get("module")
            elif isinstance(candidate, Verdict):
                candidate_key = candidate.module
            if candidate_key == module:
                payload = candidate
        if payload is None:
            verdicts[module] = failed_verdict(
                module_name,
                "missing_module_result",
                f"No analyzer result was received for {module}",
                model_version=PIPELINE_MODEL_VERSION,
            )
        else:
            verdicts[module] = _coerce_verdict(module, payload)

    score = RiskScorer().score(verdicts)
    report = persist_report(session, email_row, verdicts, score)
    outcome_status = "failed" if (email_row.status == "failed" or email_row.parse_error) else "done"
    email_row.status = outcome_status
    session.flush()
    try:
        from app.gmail.routing import route_after_report

        route_after_report(session, email_row, report)
    except Exception as exc:
        logger.warning(
            "report_auto_routing_failed",
            extra={"email_id": email_id, "error_type": type(exc).__name__},
        )
    failed_modules = [module for module in VERDICT_MODULES if verdicts[module].status == "failed"]
    logger.info(
        "email_analyzed",
        extra={
            "email_id": email_id,
            "report_id": report.report_id,
            "risk_level": score.risk_level,
            "is_incomplete": score.is_incomplete,
            "failed_modules": failed_modules,
        },
    )
    return _summary_dict(
        email_id,
        outcome_status,
        report.report_id,
        risk_score=float(score.risk_score),
        risk_level=score.risk_level,
        is_incomplete=score.is_incomplete,
    )


def run_analysis_pipeline(
    session: Session,
    email_id: int,
    *,
    analyzers: Mapping[str, Analyzer] | None = None,
) -> dict[str, Any]:
    """Synchronous in-process form of the Celery canvas (handy for tests/tools)."""
    prepared = prepare_analysis_with_session(session, email_id)
    if prepared["status"] != "analyzing":
        return prepared
    payloads: list[dict[str, Any]] = []
    for module in VERDICT_MODULES:
        analyzer = analyzers.get(module) if analyzers is not None else None
        payloads.append(analyze_module_with_session(session, email_id, module, analyzer=analyzer))
    return finalize_report_with_session(session, email_id, payloads)
