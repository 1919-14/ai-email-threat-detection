from __future__ import annotations

from pathlib import Path

import pytest
from app.core.config import Settings, get_settings
from app.db.models import Analyst, Email, MailAccount, ReferencePage, ThreatReport
from app.demo import (
    DEMO_ACCOUNT_ADDRESS,
    DEMO_REFERENCE_BRAND,
    OFFLINE_ENV,
    DemoSummary,
    seed_demo,
)
from sqlalchemy import func, select
from sqlalchemy.orm import Session

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_demo_seed_is_deterministic_complete_and_idempotent(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("MAIL_STORE_DIR", str(tmp_path / "mail"))
    monkeypatch.setenv("REFERENCE_STORE_DIR", str(tmp_path / "references"))
    for key, value in OFFLINE_ENV.items():
        monkeypatch.setenv(key, value)
    get_settings.cache_clear()
    try:
        settings = Settings(
            _env_file=None,
            mail_store_dir=str(tmp_path / "mail"),
            reference_store_dir=str(tmp_path / "references"),
            demo_analyst_email="analyst@aetd.local",
            demo_analyst_password="analyst-demo-password",
        )
        first: DemoSummary = seed_demo(
            db_session, settings=settings, samples_dir=REPO_ROOT / "samples"
        )
        assert first.analyst_created is True
        assert first.reference_page_created is True
        assert first.reports_complete is True
        assert first.sample_files == [
            "clean.eml",
            "spam.eml",
            "phishing-text.eml",
            "forged-headers.eml",
            "xss.eml",
        ]
        assert len(first.report_ids) == 5
        assert first.total_reports == 5

        analyst = db_session.scalar(select(Analyst).where(Analyst.email == "analyst@aetd.local"))
        assert analyst is not None and analyst.role == "analyst"
        account = db_session.scalar(
            select(MailAccount).where(MailAccount.address == DEMO_ACCOUNT_ADDRESS)
        )
        assert account is not None
        page = db_session.scalar(
            select(ReferencePage).where(ReferencePage.brand == DEMO_REFERENCE_BRAND)
        )
        assert page is not None and page.screenshot_path is not None
        assert Path(page.screenshot_path).is_file()
        assert db_session.scalar(select(func.count()).select_from(Email)) == 5
        assert db_session.scalar(select(func.count()).select_from(ThreatReport)) == 5

        # Deterministic second run reuses everything.
        second: DemoSummary = seed_demo(
            db_session, settings=settings, samples_dir=REPO_ROOT / "samples"
        )
        assert second.analyst_created is False
        assert second.reference_page_created is False
        assert second.report_ids == first.report_ids
        assert second.total_reports == 5
        assert db_session.scalar(select(func.count()).select_from(Email)) == 5
        assert db_session.scalar(select(func.count()).select_from(MailAccount)) == 1
        assert db_session.scalar(select(func.count()).select_from(ReferencePage)) == 1
        assert db_session.scalar(select(func.count()).select_from(ThreatReport)) == 5
    finally:
        get_settings.cache_clear()
