"""Deterministic offline demo seed and walkthrough (A16).

Run with ``python -m app.demo`` (``make demo`` wraps this inside the compose
stack). It forces the offline analyzer path (no Groq, VirusTotal, live link
checks, browser rendering or sandbox), then idempotently ensures:
- admin user (from ADMIN_EMAIL/ADMIN_PASSWORD when set) + deterministic demo analyst
- one demo EML mailbox account
- one demo reference brand page with a stored synthetic screenshot
- every ``samples/*.eml`` ingested, parsed, analysed and reported

Re-running is safe: existing rows are reused and no duplicates are created.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.security import hash_password
from app.db.base import get_session_factory
from app.db.models import Analyst, MailAccount, ReferencePage, ThreatReport
from app.db.seed import seed_admin
from app.extraction.service import parse_and_extract_email
from app.ingest.service import ingest_raw_email
from app.reference.store import ReferenceImageStore
from app.reports.pipeline import run_analysis_pipeline

DEMO_ACCOUNT_ADDRESS = "demo-mailbox@aetd.local"
DEMO_REFERENCE_BRAND = "Demo Bank"
DEMO_REFERENCE_URL = "https://demo-bank.example/login"
DEMO_REFERENCE_DOMAINS = ("demo-bank.example", "www.demo-bank.example")

OFFLINE_ENV: dict[str, str] = {
    "GROQ_API_KEY": "",
    "VIRUSTOTAL_API_KEY": "",
    "LIVE_LINK_RENDERING": "false",
    "LINK_FAST_CHECKS_LIVE": "false",
    "LINK_AGENT_ENABLED": "true",
    "TEXT_MODEL_BACKEND": "baseline",
    "SANDBOX_ENABLED": "false",
}


@dataclass
class DemoSummary:
    admin_email: str | None
    analyst_email: str
    analyst_created: bool
    account_id: int
    reference_page_id: int
    reference_page_created: bool
    sample_files: list[str] = field(default_factory=list)
    report_ids: dict[str, int] = field(default_factory=dict)
    reports_complete: bool = True
    total_reports: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "admin_email": self.admin_email,
            "analyst_email": self.analyst_email,
            "analyst_created": self.analyst_created,
            "account_id": self.account_id,
            "reference_page_id": self.reference_page_id,
            "reference_page_created": self.reference_page_created,
            "sample_files": self.sample_files,
            "report_ids": self.report_ids,
            "reports_complete": self.reports_complete,
            "total_reports": self.total_reports,
        }


def enforce_offline_env() -> None:
    """Force the deterministic offline path regardless of local .env keys."""
    for key, value in OFFLINE_ENV.items():
        os.environ[key] = value
    get_settings.cache_clear()


def _samples_dir(settings: Settings) -> Path:
    configured = Path(settings.demo_samples_dir)
    if configured.is_dir():
        return configured
    return Path(__file__).resolve().parents[2] / "samples"


def _demo_reference_png() -> bytes:
    from PIL import Image, ImageDraw

    image = Image.new("RGB", (640, 400), "#fdfbf7")
    draw = ImageDraw.Draw(image)
    draw.rectangle([0, 0, 640, 72], fill="#2d5da1")
    draw.rectangle([40, 120, 600, 148], fill="#2d2d2d")
    draw.rectangle([40, 180, 600, 210], fill="#ffffff", outline="#2d2d2d", width=3)
    draw.rectangle([40, 240, 600, 270], fill="#ffffff", outline="#2d2d2d", width=3)
    draw.rectangle([40, 310, 260, 360], fill="#fff9c4", outline="#2d2d2d", width=3)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def _ensure_analyst(session: Session, settings: Settings) -> tuple[Analyst, bool]:
    email = settings.demo_analyst_email.strip().lower()
    existing = session.scalar(select(Analyst).where(func.lower(Analyst.email) == email))
    if existing is not None:
        return existing, False
    user = Analyst(
        name="Demo User",
        email=email,
        role="user",
        password_hash=hash_password(settings.demo_analyst_password),
    )
    session.add(user)
    session.flush()
    return user, True


def _ensure_account(session: Session, owner_user_id: int) -> MailAccount:
    existing = session.scalar(
        select(MailAccount).where(MailAccount.address == DEMO_ACCOUNT_ADDRESS)
    )
    if existing is not None:
        if existing.owner_user_id is None:
            existing.owner_user_id = owner_user_id
            session.flush()
        return existing
    account = MailAccount(
        provider="eml",
        address=DEMO_ACCOUNT_ADDRESS,
        auth_type="none",
        owner_user_id=owner_user_id,
    )
    session.add(account)
    session.flush()
    return account


def _ensure_reference_page(
    session: Session,
    settings: Settings,
) -> tuple[ReferencePage, bool]:
    existing = session.scalar(
        select(ReferencePage).where(
            ReferencePage.brand == DEMO_REFERENCE_BRAND,
            ReferencePage.login_url == DEMO_REFERENCE_URL,
        )
    )
    if existing is not None:
        return existing, False
    store = ReferenceImageStore(settings.reference_store_dir)
    screenshot_path = store.save(_demo_reference_png())
    page = ReferencePage(
        brand=DEMO_REFERENCE_BRAND,
        login_url=DEMO_REFERENCE_URL,
        allowed_domains=list(DEMO_REFERENCE_DOMAINS),
        screenshot_path=screenshot_path,
    )
    session.add(page)
    session.flush()
    return page, True


def seed_demo(
    session: Session,
    *,
    settings: Settings | None = None,
    samples_dir: str | Path | None = None,
) -> DemoSummary:
    """Idempotently seed users, account, reference page and sample reports."""
    config = settings or get_settings()
    seed_admin(session)
    analyst, analyst_created = _ensure_analyst(session, config)
    account = _ensure_account(session, analyst.analyst_id)
    page, page_created = _ensure_reference_page(session, config)

    base = Path(samples_dir) if samples_dir is not None else _samples_dir(config)
    sample_names = (
        "clean.eml",
        "spam.eml",
        "phishing-text.eml",
        "forged-headers.eml",
        "xss.eml",
    )
    report_ids: dict[str, int] = {}
    used_files: list[str] = []
    for name in sample_names:
        path = base / name
        if not path.is_file():
            continue
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        used_files.append(name)
        result = ingest_raw_email(session, account, raw)
        email_row = result.email
        if email_row.status == "fetched":
            parse_and_extract_email(session, email_row)
        existing_report = session.scalar(
            select(ThreatReport).where(ThreatReport.email_id == email_row.email_id)
        )
        if existing_report is None:
            outcome = run_analysis_pipeline(session, email_row.email_id)
            report_id = outcome.get("report_id")
            if isinstance(report_id, int):
                report_ids[f"{name}#{digest[:8]}"] = report_id
        else:
            report_ids[f"{name}#{digest[:8]}"] = existing_report.report_id

    session.flush()
    reports = session.scalars(select(ThreatReport)).all()
    complete = all(not bool(report.is_incomplete) for report in reports)
    return DemoSummary(
        admin_email=config.admin_email.strip().lower() or None,
        analyst_email=analyst.email,
        analyst_created=analyst_created,
        account_id=account.account_id,
        reference_page_id=page.page_id,
        reference_page_created=page_created,
        sample_files=used_files,
        report_ids=report_ids,
        reports_complete=complete,
        total_reports=int(session.scalar(select(func.count()).select_from(ThreatReport)) or 0),
    )


def run_demo() -> DemoSummary:
    enforce_offline_env()
    settings = get_settings()
    session = get_session_factory()()
    try:
        summary = seed_demo(session, settings=settings)
        session.commit()
        return summary
    finally:
        session.close()


def main() -> int:
    summary = run_demo()
    print(f"Demo analyst: {summary.analyst_email}")
    print(
        "Demo analyst password: configured by DEMO_ANALYST_PASSWORD (see docs/viva_demo_script.md)"
    )
    if summary.admin_email:
        print(f"Admin user: {summary.admin_email}")
    print(f"Demo mailbox account #{summary.account_id}")
    print(f"Demo reference page #{summary.reference_page_id}")
    print(f"Seeded samples: {', '.join(summary.sample_files)}")
    print(f"Reports: {summary.total_reports} (all complete: {summary.reports_complete})")
    print("Open the dashboard at http://127.0.0.1:3000 and sign in.")
    print("DEMO_OK " + json.dumps(summary.as_dict(), sort_keys=True))
    return (
        0 if summary.reports_complete and summary.total_reports >= len(summary.sample_files) else 1
    )


if __name__ == "__main__":
    raise SystemExit(main())
