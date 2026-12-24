from __future__ import annotations

import io
from email.message import EmailMessage
from pathlib import Path

import pytest
from app.core.config import get_settings
from app.reports.benchmark import A15_LIMIT_MS, benchmark_email, benchmark_samples

REPO_ROOT = Path(__file__).resolve().parents[2]


def _offline_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    monkeypatch.setenv("LINK_FAST_CHECKS_LIVE", "false")
    monkeypatch.setenv("LIVE_LINK_RENDERING", "false")
    monkeypatch.setenv("TEXT_MODEL_BACKEND", "baseline")
    monkeypatch.setenv("SANDBOX_ENABLED", "false")
    get_settings.cache_clear()


def test_benign_password_protected_pdf_notice_is_low_risk(monkeypatch: pytest.MonkeyPatch) -> None:
    import pypdf

    _offline_env(monkeypatch)
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.encrypt("secret")
    buffer = io.BytesIO()
    writer.write(buffer)
    message = EmailMessage()
    message["From"] = "BSE <no-reply@bseindia.com>"
    message["To"] = "member@example.org"
    message["Subject"] = "BSE circular"
    message.set_content(
        "Dear Sir/Madam,\n\n"
        "Please use your password to open the attached PDF file sent along with this "
        "email. This is a system generated email, please do not reply.\n\n"
        "Regards,\nBSE"
    )
    message.add_attachment(
        buffer.getvalue(),
        maintype="application",
        subtype="pdf",
        filename="circular.pdf",
    )
    try:
        result = benchmark_email(message.as_bytes(), name="bse-circular")
    finally:
        get_settings.cache_clear()
    assert result["module_statuses"] == {
        "text": "ok",
        "link": "skipped",
        "image": "skipped",
        "document": "ok",
    }
    assert result["is_incomplete"] is False
    assert result["risk_level"] == "low"
    assert result["risk_score"] < 30


def test_typical_emails_reported_within_30s_cpu_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    monkeypatch.setenv("LINK_FAST_CHECKS_LIVE", "false")
    monkeypatch.setenv("LIVE_LINK_RENDERING", "false")
    monkeypatch.setenv("TEXT_MODEL_BACKEND", "baseline")
    monkeypatch.setenv("SANDBOX_ENABLED", "false")
    get_settings.cache_clear()
    try:
        results = benchmark_samples(REPO_ROOT / "samples")
    finally:
        get_settings.cache_clear()

    assert {item["sample"] for item in results} == {
        "clean.eml",
        "spam.eml",
        "phishing-text.eml",
        "forged-headers.eml",
        "xss.eml",
    }
    for item in results:
        assert item["within_a15_30s"] is True, item
        assert item["total_ms"] <= A15_LIMIT_MS, item
        assert item["total_ms"] > 0
        assert set(item["module_statuses"]) == {"text", "link", "image", "document"}
        assert not item["is_incomplete"], item
        assert 0.0 <= item["risk_score"] <= 100.0
    # sanity: risky examples score higher than the clean sample
    by_name = {item["sample"]: item for item in results}
    assert by_name["clean.eml"]["risk_score"] < by_name["phishing-text.eml"]["risk_score"]
