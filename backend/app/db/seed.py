"""Idempotent admin seed from ADMIN_EMAIL / ADMIN_PASSWORD.

Run with ``python -m app.db.seed`` (the api start command does this after
migrations). Passwords are hashed with Argon2id and never printed or logged.
"""

from __future__ import annotations

import logging

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import hash_password
from app.db.base import get_session_factory
from app.db.models import Analyst

logger = logging.getLogger(__name__)


def seed_admin(session: Session | None = None) -> str:
    """Create the admin if missing; returns created|exists|promoted|skipped.

    When a session is supplied the caller owns the transaction (we only flush);
    otherwise we open a session, commit and close it.
    """
    settings = get_settings()
    email = settings.admin_email.strip().lower()
    password = settings.admin_password
    if not email or not password:
        logger.warning(
            "admin_seed_skipped",
            extra={"reason": "ADMIN_EMAIL or ADMIN_PASSWORD is not set"},
        )
        return "skipped"

    owns_session = session is None
    db = session if session is not None else get_session_factory()()
    try:
        existing = db.scalar(select(Analyst).where(func.lower(Analyst.email) == email))
        if existing is not None:
            if existing.role != "admin":
                existing.role = "admin"
                if owns_session:
                    db.commit()
                else:
                    db.flush()
                logger.info("admin_promoted", extra={"analyst_id": existing.analyst_id})
                return "promoted"
            logger.info("admin_seed_exists", extra={"analyst_id": existing.analyst_id})
            return "exists"

        admin = Analyst(
            name="Administrator",
            email=email,
            role="admin",
            password_hash=hash_password(password),
        )
        db.add(admin)
        if owns_session:
            db.commit()
        else:
            db.flush()
        logger.info("admin_seeded", extra={"analyst_id": admin.analyst_id})
        return "created"
    except Exception:
        db.rollback()
        raise
    finally:
        if owns_session:
            db.close()


def main() -> int:
    status = seed_admin()
    print(f"admin seed: {status}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
