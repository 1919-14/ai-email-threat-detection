"""Special Queue per-user allowlist API (Phase 9.5)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.allowlist.service import (
    AllowlistError,
    allowlist_entry_out,
    create_allowlist_entry,
    delete_allowlist_entry,
    list_allowlist,
)
from app.api.deps import require_user
from app.db.base import get_db
from app.db.models import Analyst
from app.schemas.allowlist import AllowlistCreate, AllowlistDeleteOut, AllowlistOut

router = APIRouter(prefix="/allowlist", tags=["allowlist"])


@router.get("", response_model=list[AllowlistOut])
def list_allowlist_endpoint(
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> list[AllowlistOut]:
    rows = list_allowlist(db, current_user)
    return [
        AllowlistOut.model_validate(allowlist_entry_out(entry, owner_email))
        for entry, owner_email in rows
    ]


@router.post("", response_model=AllowlistOut, status_code=status.HTTP_201_CREATED)
def create_allowlist_endpoint(
    payload: AllowlistCreate,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> AllowlistOut:
    try:
        entry = create_allowlist_entry(
            db,
            user=current_user,
            kind=payload.kind,
            value=payload.value,
            note=payload.note,
        )
        db.commit()
        db.refresh(entry)
    except AllowlistError as exc:
        db.rollback()
        if exc.reason == "duplicate_entry":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Sender or domain is already in the Special Queue",
            ) from exc
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid email address or domain",
        ) from exc
    return AllowlistOut.model_validate(allowlist_entry_out(entry))


@router.delete("/{allowed_id}", response_model=AllowlistDeleteOut)
def delete_allowlist_endpoint(
    allowed_id: int,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> AllowlistDeleteOut:
    deleted = delete_allowlist_entry(db, user=current_user, allowed_id=allowed_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Allowlist entry not found"
        )
    db.commit()
    return AllowlistDeleteOut(allowed_id=allowed_id, deleted=True)
