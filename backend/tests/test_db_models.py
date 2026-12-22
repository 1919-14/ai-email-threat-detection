from __future__ import annotations

import contextlib
from decimal import Decimal
from typing import Any

import pytest
from app.db.models import (
    AnalysisResult,
    Analyst,
    Attachment,
    Email,
    Explanation,
    Feedback,
    Link,
    MailAccount,
    ReferencePage,
    SenderGeo,
    ThreatReport,
)
from sqlalchemy import delete, func, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session


def add_account(session: Session, address: str = "inbox@example.com") -> MailAccount:
    account = MailAccount(provider="imap", address=address, auth_type="password")
    session.add(account)
    session.flush()
    return account


def add_email(
    session: Session,
    account: MailAccount,
    *,
    message_hash: str = "a" * 64,
    message_id: str = "<m1@example.com>",
    status: str | None = None,
) -> Email:
    kwargs: dict[str, Any] = {}
    if status is not None:
        kwargs["status"] = status
    email = Email(
        account_id=account.account_id,
        message_id=message_id,
        message_hash=message_hash,
        sender="Sender <s@example.com>",
        subject="Hello",
        body="Body",
        **kwargs,
    )
    session.add(email)
    session.flush()
    return email


def add_analyst(
    session: Session, email: str = "analyst@example.com", role: str = "analyst"
) -> Analyst:
    analyst = Analyst(name="Test Analyst", email=email, role=role, password_hash="argon2-hash")
    session.add(analyst)
    session.flush()
    return analyst


def add_report(
    session: Session,
    email: Email,
    *,
    risk_score: str = "42.50",
    risk_level: str = "medium",
) -> ThreatReport:
    report = ThreatReport(
        email_id=email.email_id,
        risk_score=Decimal(risk_score),
        risk_level=risk_level,
    )
    session.add(report)
    session.flush()
    return report


def build_graph(session: Session) -> dict[str, Any]:
    account = add_account(session)
    email = add_email(session, account)
    geo = SenderGeo(
        email_id=email.email_id,
        sender_ip="203.0.113.10",
        country="India",
        city="Indore",
        latitude=Decimal("22.719600"),
        longitude=Decimal("75.857700"),
    )
    page = ReferencePage(
        brand="Example Bank",
        login_url="https://login.example-bank.test/",
        allowed_domains=["example-bank.test"],
    )
    session.add_all([geo, page])
    session.flush()
    link = Link(
        email_id=email.email_id,
        page_id=page.page_id,
        url="https://evil.test/login",
        domain="evil.test",
        anchor_text="Login",
        dns_result={"a": ["203.0.113.20"]},
    )
    attachment = Attachment(
        email_id=email.email_id,
        file_name="invoice.pdf",
        file_type="application/pdf",
        sha256="b" * 64,
        size=1234,
        is_inline_image=False,
        file_path="/data/mail/x/invoice.pdf",
    )
    report = add_report(session, email)
    result = AnalysisResult(
        report_id=report.report_id,
        module="text",
        status="ok",
        verdict="phishing",
        score=Decimal("0.8125"),
        evidence=[{"code": "TEXT_PHISHING", "severity": "high", "detail": "x"}],
        model_version="rules-v0",
    )
    explanation = Explanation(
        report_id=report.report_id,
        llm_model="template",
        explanation_text="explain",
    )
    analyst = add_analyst(session)
    feedback = Feedback(
        report_id=report.report_id,
        analyst_id=analyst.analyst_id,
        label="correct",
        comment="ok",
    )
    session.add_all([link, attachment, result, explanation, feedback])
    session.flush()
    return {
        "account": account,
        "email": email,
        "geo": geo,
        "page": page,
        "link": link,
        "attachment": attachment,
        "report": report,
        "result": result,
        "explanation": explanation,
        "analyst": analyst,
        "feedback": feedback,
    }


def count_rows(session: Session, model: type[Any]) -> int:
    return session.execute(select(func.count()).select_from(model)).scalar_one()


def test_duplicate_message_hash_for_same_account_rejected(db_session: Session) -> None:
    account = add_account(db_session)
    add_email(db_session, account, message_hash="c" * 64)

    with pytest.raises(IntegrityError):
        add_email(db_session, account, message_hash="c" * 64, message_id="<m2@example.com>")

    db_session.rollback()
    other_account = add_account(db_session, address="second@example.com")
    email = add_email(
        db_session, other_account, message_hash="c" * 64, message_id="<m3@example.com>"
    )
    assert email.email_id > 0


def test_duplicate_report_for_same_email_rejected(db_session: Session) -> None:
    account = add_account(db_session)
    email = add_email(db_session, account)
    add_report(db_session, email)

    with pytest.raises(IntegrityError):
        add_report(db_session, email)

    db_session.rollback()


def test_email_requires_existing_account(db_session: Session) -> None:
    db_session.add(Email(account_id=999_999, message_id="<x@y>", message_hash="d" * 64))

    with pytest.raises(IntegrityError):
        db_session.flush()

    db_session.rollback()


def test_link_and_feedback_require_existing_parents(db_session: Session) -> None:
    db_session.add(Link(email_id=999_999, url="https://example.test/"))
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    db_session.add(Feedback(report_id=999_999, analyst_id=999_999, label="correct"))
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()


def test_one_to_one_constraints(db_session: Session) -> None:
    account = add_account(db_session)
    email = add_email(db_session, account)
    db_session.add(SenderGeo(email_id=email.email_id, sender_ip="203.0.113.1"))
    db_session.flush()

    with pytest.raises(IntegrityError):
        db_session.add(SenderGeo(email_id=email.email_id, sender_ip="203.0.113.2"))
        db_session.flush()
    db_session.rollback()

    account = add_account(db_session)
    email = add_email(db_session, account)
    report = add_report(db_session, email)
    db_session.add(Explanation(report_id=report.report_id, explanation_text="one"))
    db_session.flush()

    with pytest.raises(IntegrityError):
        db_session.add(Explanation(report_id=report.report_id, explanation_text="two"))
        db_session.flush()
    db_session.rollback()


def test_unique_account_address_and_analyst_email(db_session: Session) -> None:
    add_account(db_session, address="unique@example.com")
    with pytest.raises(IntegrityError):
        add_account(db_session, address="unique@example.com")
    db_session.rollback()

    add_analyst(db_session, email="dup@example.com")
    with pytest.raises(IntegrityError):
        add_analyst(db_session, email="dup@example.com")
    db_session.rollback()


def test_invalid_analyst_role_rejected(db_session: Session) -> None:
    db_session.add(
        Analyst(name="Bad", email="bad@example.com", role="superuser", password_hash="x")
    )

    with pytest.raises(DBAPIError):
        db_session.flush()

    db_session.rollback()


def test_invalid_email_status_rejected(db_session: Session) -> None:
    account = add_account(db_session)
    db_session.add(
        Email(
            account_id=account.account_id,
            message_id="<x@y>",
            message_hash="e" * 64,
            status="archived",
        )
    )

    with pytest.raises(DBAPIError):
        db_session.flush()

    db_session.rollback()


def test_invalid_report_risk_level_rejected(db_session: Session) -> None:
    account = add_account(db_session)
    email = add_email(db_session, account)
    db_session.add(
        ThreatReport(email_id=email.email_id, risk_score=Decimal("10.00"), risk_level="severe")
    )

    with pytest.raises(DBAPIError):
        db_session.flush()

    db_session.rollback()


def test_invalid_analysis_module_and_feedback_label_rejected(db_session: Session) -> None:
    graph = build_graph(db_session)
    db_session.add(AnalysisResult(report_id=graph["report"].report_id, module="audio", status="ok"))
    with pytest.raises(DBAPIError):
        db_session.flush()
    db_session.rollback()

    graph = build_graph(db_session)
    db_session.add(
        Feedback(
            report_id=graph["report"].report_id,
            analyst_id=graph["analyst"].analyst_id,
            label="maybe",
        )
    )
    with pytest.raises(DBAPIError):
        db_session.flush()
    db_session.rollback()


def test_delete_email_cascades_to_all_children(db_session: Session) -> None:
    graph = build_graph(db_session)

    db_session.execute(delete(Email).where(Email.email_id == graph["email"].email_id))
    db_session.flush()

    for model in (SenderGeo, Link, Attachment, ThreatReport, AnalysisResult, Explanation, Feedback):
        assert count_rows(db_session, model) == 0, f"{model.__tablename__} should be cascaded"
    assert count_rows(db_session, MailAccount) == 1
    assert count_rows(db_session, ReferencePage) == 1
    assert count_rows(db_session, Analyst) == 1


def test_delete_report_cascades_to_results_explanation_feedback(db_session: Session) -> None:
    graph = build_graph(db_session)

    db_session.execute(
        delete(ThreatReport).where(ThreatReport.report_id == graph["report"].report_id)
    )
    db_session.flush()

    assert count_rows(db_session, AnalysisResult) == 0
    assert count_rows(db_session, Explanation) == 0
    assert count_rows(db_session, Feedback) == 0
    assert count_rows(db_session, Email) == 1
    assert count_rows(db_session, SenderGeo) == 1
    assert count_rows(db_session, Link) == 1
    assert count_rows(db_session, Attachment) == 1


def test_reference_page_referenced_by_link_cannot_be_deleted(db_session: Session) -> None:
    graph = build_graph(db_session)

    with pytest.raises(IntegrityError):
        db_session.execute(
            delete(ReferencePage).where(ReferencePage.page_id == graph["page"].page_id)
        )

    db_session.rollback()


def test_analyst_with_feedback_cannot_be_deleted(db_session: Session) -> None:
    graph = build_graph(db_session)

    with pytest.raises(IntegrityError):
        db_session.execute(delete(Analyst).where(Analyst.analyst_id == graph["analyst"].analyst_id))

    db_session.rollback()


def test_account_with_emails_cannot_be_deleted_without_cascade(db_session: Session) -> None:
    account = add_account(db_session)
    add_email(db_session, account)

    with pytest.raises(IntegrityError):
        db_session.execute(delete(MailAccount).where(MailAccount.account_id == account.account_id))

    db_session.rollback()


def test_json_decimal_and_defaults_roundtrip(db_session: Session) -> None:
    graph = build_graph(db_session)
    db_session.expire_all()

    link = db_session.get(Link, graph["link"].link_id)
    assert link is not None
    assert link.dns_result == {"a": ["203.0.113.20"]}

    report = db_session.get(ThreatReport, graph["report"].report_id)
    assert report is not None
    assert report.risk_score == Decimal("42.50")
    assert report.is_incomplete is False
    assert report.created_at is not None

    result = db_session.get(AnalysisResult, graph["result"].result_id)
    assert result is not None
    assert result.score == Decimal("0.8125")
    assert result.evidence == [{"code": "TEXT_PHISHING", "severity": "high", "detail": "x"}]

    geo = db_session.get(SenderGeo, graph["geo"].geo_id)
    assert geo is not None
    assert geo.latitude == Decimal("22.719600")
    assert geo.longitude == Decimal("75.857700")

    page = db_session.get(ReferencePage, graph["page"].page_id)
    assert page is not None
    assert page.allowed_domains == ["example-bank.test"]

    email = db_session.get(Email, graph["email"].email_id)
    assert email is not None
    assert email.status == "fetched"
    assert email.subject == "Hello"

    fresh_account = add_account(db_session, address="fresh@example.com")
    fresh_email = add_email(db_session, fresh_account, message_hash="f" * 64)
    assert fresh_email.status == "fetched"


def test_get_engine_and_get_db_use_configured_url(
    monkeypatch: pytest.MonkeyPatch, db_url: str, migrated_db: Any
) -> None:
    from app.core.config import get_settings
    from app.db import base

    monkeypatch.setenv("DATABASE_URL", db_url)
    get_settings.cache_clear()
    base.reset_engine()
    try:
        engine = base.get_engine()
        assert engine is base.get_engine()
        with engine.connect() as connection:
            assert connection.execute(text("SELECT 1")).scalar_one() == 1

        generator = base.get_db()
        session = next(generator)
        assert session.execute(text("SELECT 1")).scalar_one() == 1
        with contextlib.suppress(StopIteration):
            next(generator)
    finally:
        get_settings.cache_clear()
        base.reset_engine()
