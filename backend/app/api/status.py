"""Admin-only system status endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.api.health import collect_health
from app.core.config import get_settings
from app.db.base import get_db
from app.db.models import Analyst, MailAccount
from app.schemas.status import StatusOut

router = APIRouter(tags=["status"])


@router.get("/status", response_model=StatusOut)
def system_status(
    admin: Analyst = Depends(require_admin),
    db: Session = Depends(get_db),
) -> StatusOut:
    health = collect_health(get_settings())
    account_count = db.scalar(select(func.count()).select_from(MailAccount)) or 0
    last_sync = db.scalar(select(func.max(MailAccount.last_sync)))
    return StatusOut(
        status=health["status"],
        version=health["version"],
        dependencies=health["dependencies"],
        account_count=account_count,
        last_sync=last_sync,
    )
