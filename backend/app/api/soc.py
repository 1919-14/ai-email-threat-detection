"""Admin-only SOC dashboard API (Phase 9.8). Every endpoint requires role admin."""

from __future__ import annotations

from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.allowlist.service import allowlist_entry_out, list_allowlist
from app.api.deps import require_admin
from app.db.base import get_db
from app.db.models import Analyst
from app.schemas.allowlist import AllowlistOut
from app.schemas.soc import (
    SocAccountHealthOut,
    SocAuditListOut,
    SocOverviewOut,
    SocThreatListOut,
)
from app.soc.service import (
    list_soc_audit,
    list_soc_threats,
    soc_accounts_health,
    soc_overview,
)

router = APIRouter(
    prefix="/soc",
    tags=["soc"],
    dependencies=[Depends(require_admin)],
)


@router.get("/overview", response_model=SocOverviewOut)
def soc_overview_endpoint(db: Session = Depends(get_db)) -> SocOverviewOut:
    return soc_overview(db)


@router.get("/threats", response_model=SocThreatListOut)
def soc_threats_endpoint(
    level: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    date_from: date | None = Query(default=None),
    date_to: date | None = Query(default=None),
    folder: str | None = Query(default=None, max_length=64),
    label: str | None = Query(default=None, max_length=64),
    incomplete: bool | None = Query(default=None),
    search: str | None = Query(default=None, max_length=200),
    owner_email: str | None = Query(default=None, max_length=320),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> SocThreatListOut:
    if date_from is not None and date_to is not None and date_to < date_from:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="date_to must not be before date_from",
        )
    items, total = list_soc_threats(
        db,
        level=level,
        date_from=date_from,
        date_to=date_to,
        folder=folder,
        label=label,
        incomplete=incomplete,
        search=search,
        owner_email=owner_email,
        limit=limit,
        offset=offset,
    )
    return SocThreatListOut(items=items, total=total, limit=limit, offset=offset)


@router.get("/allowlist", response_model=list[AllowlistOut])
def soc_allowlist_endpoint(
    admin: Analyst = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[AllowlistOut]:
    rows = list_allowlist(db, admin)
    return [
        AllowlistOut.model_validate(allowlist_entry_out(entry, owner_email))
        for entry, owner_email in rows
    ]


@router.get("/accounts-health", response_model=list[SocAccountHealthOut])
def soc_accounts_health_endpoint(
    db: Session = Depends(get_db),
) -> list[SocAccountHealthOut]:
    return soc_accounts_health(db)


@router.get("/audit", response_model=SocAuditListOut)
def soc_audit_endpoint(
    action: str | None = Query(default=None, max_length=64),
    result: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> SocAuditListOut:
    items, total = list_soc_audit(db, action=action, result=result, limit=limit, offset=offset)
    return SocAuditListOut(items=items, total=total, limit=limit, offset=offset)
