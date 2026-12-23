from __future__ import annotations

import csv
import io
import json

import pytest
from app.core.security import create_access_token
from app.db.models import Analyst, Email, Feedback, MailAccount, ThreatReport
from app.feedback.service import (
    CSV_COLUMNS,
    FeedbackExportRow,
    feedback_to_csv,
)
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session


def _make_user(session: Session, email: str, role: str) -> Analyst:
    user = Analyst(name=role.title(), email=email, role=role, password_hash="not-used")
    session.add(user)
    session.flush()
    return user


def _headers_for(user: Analyst) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.analyst_id, user.role)}"}


def _seed_report(
    session: Session, *, hash_char: str = "b", owner_user_id: int | None = None
) -> ThreatReport:
    account = MailAccount(
        provider="eml",
        address=f"feedback-{hash_char}@example.test",
        auth_type="none",
        owner_user_id=owner_user_id,
    )
    session.add(account)
    session.flush()
    email_row = Email(
        account_id=account.account_id,
        message_id=f"<feedback-{hash_char}@example.test>",
        sender="sender@example.test",
        subject="Feedback test",
        body="hello",
        message_hash=hash_char * 64,
        status="done",
    )
    session.add(email_row)
    session.flush()
    report = ThreatReport(
        email_id=email_row.email_id,
        risk_score=82.5,
        risk_level="critical",
        is_incomplete=False,
        summary="Critical risk",
    )
    session.add(report)
    session.flush()
    return report


def test_feedback_csv_export_escapes_formula_injection() -> None:
    rows = [
        FeedbackExportRow(
            feedback_id=1,
            report_id=2,
            email_id=3,
            label="false_positive",
            comment='=HYPERLINK("http://evil.example","click")',
            created_at="2026-12-23T10:00:00",
            risk_level="high",
            risk_score=76.0,
            is_incomplete=False,
            analyst_id=4,
            analyst_email="analyst@example.test",
        ),
        FeedbackExportRow(
            feedback_id=2,
            report_id=2,
            email_id=3,
            label="correct",
            comment="  line1\nline2, with comma",
            created_at="",
            risk_level="high",
            risk_score=76.0,
            is_incomplete=True,
            analyst_id=4,
            analyst_email="analyst@example.test",
        ),
    ]
    rendered = feedback_to_csv(rows)
    parsed = list(csv.reader(io.StringIO(rendered)))
    assert tuple(parsed[0]) == CSV_COLUMNS
    assert parsed[1][4] == '\'=HYPERLINK("http://evil.example","click")'
    assert parsed[2][4] == "  line1\nline2, with comma"
    assert parsed[2][8] == "true"
    assert feedback_to_csv([]).strip() == ",".join(CSV_COLUMNS)


def test_feedback_post_get_export_and_validation(
    api_client: TestClient, db_session: Session
) -> None:
    analyst = _make_user(db_session, "feedback-analyst@example.com", "user")
    other = _make_user(db_session, "feedback-other@example.com", "admin")
    report = _seed_report(db_session, owner_user_id=analyst.analyst_id)
    headers = _headers_for(analyst)

    created = api_client.post(
        f"/api/v1/reports/{report.report_id}/feedback",
        headers=headers,
        json={"label": "false_positive", "comment": "  Looks legitimate, customer invoice.  "},
    )
    assert created.status_code == 201, created.text
    payload = created.json()
    assert payload["report_id"] == report.report_id
    assert payload["analyst_id"] == analyst.analyst_id
    assert payload["label"] == "false_positive"
    assert payload["comment"] == "Looks legitimate, customer invoice."
    assert payload["feedback_id"] > 0

    row = db_session.get(Feedback, payload["feedback_id"])
    assert row is not None
    assert row.analyst_id == analyst.analyst_id

    # Admin can also submit; blank comments are stored as null.
    second = api_client.post(
        f"/api/v1/reports/{report.report_id}/feedback",
        headers=_headers_for(other),
        json={"label": "correct", "comment": "   "},
    )
    assert second.status_code == 201
    assert second.json()["analyst_id"] == other.analyst_id
    assert second.json()["comment"] is None

    # CSV export contains both rows with headers and attachment headers.
    assert api_client.get("/api/v1/feedback/export", headers=headers).status_code == 403
    admin_headers = _headers_for(other)
    csv_response = api_client.get("/api/v1/feedback/export?format=csv", headers=admin_headers)
    assert csv_response.status_code == 200
    assert csv_response.headers["content-type"].startswith("text/csv")
    assert "attachment" in csv_response.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(csv_response.text)))
    assert len(rows) == 2
    assert rows[0]["report_id"] == str(report.report_id)
    assert rows[0]["label"] == "false_positive"
    assert rows[0]["comment"] == "Looks legitimate, customer invoice."
    assert rows[0]["analyst_email"] == "feedback-analyst@example.com"
    assert rows[0]["risk_level"] == "critical"
    assert rows[0]["risk_score"] == "82.5"
    assert rows[0]["is_incomplete"] == "false"
    assert rows[1]["label"] == "correct"
    assert rows[1]["comment"] == ""

    # JSON export.
    json_response = api_client.get("/api/v1/feedback/export?format=json", headers=admin_headers)
    assert json_response.status_code == 200
    assert json_response.headers["content-disposition"].endswith('"feedback.json"')
    exported = json_response.json()
    assert exported["total"] == 2
    assert exported["items"][0]["label"] == "false_positive"
    assert exported["items"][0]["email_id"] == report.email_id
    assert exported["items"][0]["analyst_email"] == "feedback-analyst@example.com"

    # Validation errors.
    assert (
        api_client.post(
            f"/api/v1/reports/{report.report_id}/feedback",
            headers=headers,
            json={"label": "maybe"},
        ).status_code
        == 422
    )
    assert (
        api_client.post(
            f"/api/v1/reports/{report.report_id}/feedback",
            headers=headers,
            json={"label": "correct", "comment": "x" * 2001},
        ).status_code
        == 422
    )
    assert (
        api_client.post(
            f"/api/v1/reports/{report.report_id}/feedback",
            headers=headers,
            json={
                "label": "correct",
                "comment": "ok",
                "analyst_id": other.analyst_id,
            },
        ).status_code
        == 422
    )
    assert (
        api_client.post(
            f"/api/v1/reports/{report.report_id}/feedback",
            headers=headers,
            json={},
        ).status_code
        == 422
    )

    # Unknown report -> 404 and no row written.
    before = db_session.scalar(select(func.count()).select_from(Feedback))
    missing = api_client.post(
        "/api/v1/reports/999999/feedback",
        headers=headers,
        json={"label": "correct"},
    )
    assert missing.status_code == 404
    assert db_session.scalar(select(func.count()).select_from(Feedback)) == before


def test_feedback_and_export_require_authentication(api_client: TestClient) -> None:
    create = api_client.post("/api/v1/reports/1/feedback", json={"label": "correct"})
    assert create.status_code == 401
    assert create.headers["www-authenticate"] == "Bearer"
    export = api_client.get("/api/v1/feedback/export")
    assert export.status_code == 401
    assert export.headers["www-authenticate"] == "Bearer"


def test_feedback_export_json_is_valid_and_csv_formula_safe_via_api(
    api_client: TestClient, db_session: Session
) -> None:
    analyst = _make_user(db_session, "feedback-formula@example.com", "user")
    admin = _make_user(db_session, "feedback-formula-admin@example.com", "admin")
    report = _seed_report(db_session, hash_char="c", owner_user_id=analyst.analyst_id)
    headers = _headers_for(analyst)
    admin_headers = _headers_for(admin)
    response = api_client.post(
        f"/api/v1/reports/{report.report_id}/feedback",
        headers=headers,
        json={"label": "false_negative", "comment": "+SUM(A1:A2)"},
    )
    assert response.status_code == 201
    exported = api_client.get("/api/v1/feedback/export?format=csv", headers=admin_headers)
    rows = list(csv.DictReader(io.StringIO(exported.text)))
    assert rows[0]["comment"] == "'+SUM(A1:A2)"
    json_export = api_client.get("/api/v1/feedback/export?format=json", headers=admin_headers)
    assert json.loads(json_export.text)["items"][0]["comment"] == "+SUM(A1:A2)"

    # Invalid format rejected by query validation.
    assert (
        api_client.get("/api/v1/feedback/export?format=xml", headers=admin_headers).status_code
        == 422
    )


@pytest.mark.parametrize("label", ["correct", "false_positive", "false_negative"])
def test_all_feedback_labels_accepted(
    api_client: TestClient, db_session: Session, label: str
) -> None:
    analyst = _make_user(db_session, f"label-{label}@example.com", "user")
    report = _seed_report(
        db_session, hash_char=str(len(label))[-1], owner_user_id=analyst.analyst_id
    )
    response = api_client.post(
        f"/api/v1/reports/{report.report_id}/feedback",
        headers=_headers_for(analyst),
        json={"label": label},
    )
    assert response.status_code == 201
    assert response.json()["label"] == label
