"""SSRF-safe remote image proxy for HTML <img src="http..."> references."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analyzers.ssrf import FetchError, SafeFetcher, SSRFError
from app.api.deps import owned_scope_user_id, require_user
from app.db.base import get_db
from app.db.models import Analyst, Email, MailAccount
from app.extraction.filetype import detect_file_type
from app.extraction.links import normalize_url
from app.extraction.remote_images import remote_images_for_email
from app.reports.safe_images import (
    MAX_RENDER_IMAGE_BYTES,
    SAFE_IMAGE_TYPES,
    images_restricted,
)

router = APIRouter(prefix="/emails", tags=["remote-images"])


@router.get("/{email_id}/remote-image")
def get_remote_image(
    email_id: int,
    src: str = Query(min_length=1, max_length=4096),
    current_user: Analyst = Depends(require_user),
    db: Session = Depends(get_db),
) -> Response:
    statement = (
        select(Email)
        .join(MailAccount, MailAccount.account_id == Email.account_id)
        .where(Email.email_id == email_id)
    )
    owner_scope = owned_scope_user_id(current_user)
    if owner_scope is not None:
        statement = statement.where(MailAccount.owner_user_id == owner_scope)
    email_row = db.scalar(statement)
    if email_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Email not found")
    normalized = normalize_url(src)
    if normalized is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid image URL")
    url = normalized[0]
    refs = remote_images_for_email(email_row)
    if not any(ref.url == url for ref in refs):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Image URL is not referenced by this email",
        )
    if images_restricted(db, email_row):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Images are hidden because this email was detected as malicious",
        )
    fetcher = SafeFetcher(
        timeout=8.0,
        max_redirects=4,
        max_bytes=MAX_RENDER_IMAGE_BYTES,
    )
    try:
        result = fetcher.fetch(url)
    except (SSRFError, FetchError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Remote image could not be fetched safely",
        ) from exc
    if result.status_code != 200 or not result.body:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Remote image could not be fetched safely",
        )
    if len(result.body) > MAX_RENDER_IMAGE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Remote image is too large",
        )
    detected = detect_file_type(result.body, None)
    if detected not in SAFE_IMAGE_TYPES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Remote image type is not safe to display",
        )
    extension = detected.rsplit("/", 1)[-1]
    return Response(
        content=result.body,
        media_type=detected,
        headers={
            "Content-Disposition": f'inline; filename="remote-image.{extension}"',
            "Cache-Control": "private, max-age=300",
            "Content-Security-Policy": "default-src 'none'; sandbox",
        },
    )
