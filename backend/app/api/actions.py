"""Folder listing and explicit mailbox actions (quarantine/verify/move/spam)."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.api.deps import require_user
from app.db.base import get_db
from app.db.models import Analyst, Email, MailAccount
from app.gmail.labels import sanitize_custom_label_name
from app.gmail.routing import (
    FOLDER_DISPLAY_NAMES,
    FOLDER_INBOX,
    FOLDER_QUARANTINE,
    FOLDER_SENT,
    FOLDER_SPAM,
    FOLDER_SPECIAL_QUEUE,
    FOLDER_UNVERIFIED,
    FOLDER_VERIFIED,
    STANDARD_FOLDERS,
    RoutingActionError,
    apply_folder,
)
from app.schemas.report import EmailReadOut, FolderOut, MailboxActionOut, MoveRequest

router = APIRouter(tags=["mailbox-actions"])


def _owned_email(db: Session, email_id: int, user: Analyst) -> Email:
    statement = select(Email).where(Email.email_id == email_id)
    if user.role != "admin":
        statement = statement.join(MailAccount, MailAccount.account_id == Email.account_id).where(
            MailAccount.owner_user_id == user.analyst_id
        )
    email_row = db.scalar(statement)
    if email_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Email not found")
    return email_row


def _perform(
    db: Session,
    email_row: Email,
    folder: str,
    *,
    user: Analyst,
    action: str,
) -> MailboxActionOut:
    try:
        result = apply_folder(
            db,
            email_row,
            folder,
            actor_user_id=user.analyst_id,
            action=action,
        )
        db.commit()
    except RoutingActionError as exc:
        db.commit()
        if exc.retryable:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Gmail action failed; please retry",
            ) from exc
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid folder or label",
        ) from exc
    return MailboxActionOut(
        email_id=result.email_id,
        folder=result.folder,
        action=result.action,
        changed=result.changed,
        labels_before=list(result.labels_before),
        labels_after=list(result.labels_after),
    )


@router.get("/folders", response_model=list[FolderOut])
def list_folders(
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> list[FolderOut]:
    statement = select(
        Email.folder,
        func.count(),
        func.sum(case((Email.is_read.is_(False), 1), else_=0)),
    ).join(MailAccount, MailAccount.account_id == Email.account_id)
    if current_user.role != "admin":
        statement = statement.where(MailAccount.owner_user_id == current_user.analyst_id)
    grouped = db.execute(statement.group_by(Email.folder)).all()
    counts: dict[str, int] = {}
    unread_counts: dict[str, int] = {}
    for folder, count, unread in grouped:
        key = str(folder or "inbox")
        counts[key] = int(count or 0)
        unread_counts[key] = int(unread or 0)
    folders: list[FolderOut] = []
    for key in STANDARD_FOLDERS:
        label_name = {
            FOLDER_SPECIAL_QUEUE: "Special-Queue",
            FOLDER_VERIFIED: "AI-Verified",
            FOLDER_QUARANTINE: "AI-Quarantine",
            FOLDER_SPAM: "Spam",
            FOLDER_SENT: "SENT",
            FOLDER_INBOX: None,
            FOLDER_UNVERIFIED: None,
        }[key]
        folders.append(
            FolderOut(
                key=key,
                name=FOLDER_DISPLAY_NAMES[key],
                label_name=label_name,
                count=counts.get(key, 0),
                unread_count=unread_counts.get(key, 0),
            )
        )
    for key, count in sorted(counts.items()):
        if key.startswith("custom:"):
            label_name = key.split(":", 1)[1]
            folders.append(
                FolderOut(
                    key=key,
                    name=label_name.removeprefix("AI-Folder-"),
                    label_name=label_name,
                    count=count,
                    unread_count=unread_counts.get(key, 0),
                )
            )
    return folders


@router.post("/emails/{email_id}/read", response_model=EmailReadOut)
def mark_email_read(
    email_id: int,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> EmailReadOut:
    email_row = _owned_email(db, email_id, current_user)
    if not email_row.is_read:
        email_row.is_read = True
        email_row.read_at = datetime.now(UTC).replace(tzinfo=None)
        db.commit()
    return EmailReadOut(
        email_id=email_row.email_id,
        is_read=True,
        read_at=email_row.read_at,
    )


@router.post("/emails/{email_id}/unread", response_model=EmailReadOut)
def mark_email_unread(
    email_id: int,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> EmailReadOut:
    email_row = _owned_email(db, email_id, current_user)
    if email_row.is_read or email_row.read_at is not None:
        email_row.is_read = False
        email_row.read_at = None
        db.commit()
    return EmailReadOut(email_id=email_row.email_id, is_read=False, read_at=None)


@router.post("/emails/{email_id}/quarantine", response_model=MailboxActionOut)
def quarantine_email(
    email_id: int,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> MailboxActionOut:
    email_row = _owned_email(db, email_id, current_user)
    return _perform(db, email_row, FOLDER_QUARANTINE, user=current_user, action="quarantine")


@router.post("/emails/{email_id}/verify", response_model=MailboxActionOut)
def verify_email(
    email_id: int,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> MailboxActionOut:
    email_row = _owned_email(db, email_id, current_user)
    return _perform(db, email_row, FOLDER_VERIFIED, user=current_user, action="verify")


@router.post("/emails/{email_id}/unquarantine", response_model=MailboxActionOut)
def unquarantine_email(
    email_id: int,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> MailboxActionOut:
    email_row = _owned_email(db, email_id, current_user)
    return _perform(db, email_row, FOLDER_INBOX, user=current_user, action="unquarantine")


@router.post("/emails/{email_id}/mark-spam", response_model=MailboxActionOut)
def mark_spam_email(
    email_id: int,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> MailboxActionOut:
    email_row = _owned_email(db, email_id, current_user)
    return _perform(db, email_row, FOLDER_SPAM, user=current_user, action="mark_spam")


@router.post("/emails/{email_id}/move", response_model=MailboxActionOut)
def move_email(
    email_id: int,
    payload: MoveRequest,
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> MailboxActionOut:
    email_row = _owned_email(db, email_id, current_user)
    folder = payload.folder.strip()
    if folder not in STANDARD_FOLDERS:
        if not folder.startswith("custom:"):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid folder")
        try:
            label_name = sanitize_custom_label_name(folder.split(":", 1)[1])
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid custom label"
            ) from exc
        folder = f"custom:{label_name}"
    return _perform(db, email_row, folder, user=current_user, action="move")
