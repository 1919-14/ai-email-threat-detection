"""Admin-only reference pages API.

POST captures a screenshot through the isolated browser service and stores it
under the reference image directory; GET lists references for visual matching.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.analyzers.browser_client import (
    BrowserRenderer,
    BrowserRenderError,
    get_browser_renderer,
)
from app.api.deps import require_admin
from app.core.domains import domains_from_json
from app.db.base import get_db
from app.db.models import Analyst, ReferencePage
from app.reference.store import (
    ReferenceImageStore,
    ReferenceStoreError,
    get_reference_store,
)
from app.schemas.reference import ReferencePageCreate, ReferencePageOut

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/reference-pages", tags=["reference-pages"])


def _to_out(page: ReferencePage) -> ReferencePageOut:
    return ReferencePageOut(
        page_id=page.page_id,
        brand=page.brand,
        login_url=page.login_url,
        allowed_domains=domains_from_json(page.allowed_domains),
        has_screenshot=bool(page.screenshot_path),
    )


@router.get("", response_model=list[ReferencePageOut])
def list_reference_pages(
    _admin: Analyst = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[ReferencePageOut]:
    pages = db.scalars(select(ReferencePage).order_by(ReferencePage.page_id)).all()
    return [_to_out(page) for page in pages]


@router.post("", response_model=ReferencePageOut, status_code=status.HTTP_201_CREATED)
def create_reference_page(
    payload: ReferencePageCreate,
    admin: Analyst = Depends(require_admin),
    db: Session = Depends(get_db),
    renderer: BrowserRenderer = Depends(get_browser_renderer),
    store: ReferenceImageStore = Depends(get_reference_store),
) -> ReferencePageOut:
    try:
        rendered = renderer.render(payload.login_url)
    except BrowserRenderError as exc:
        logger.warning(
            "reference_screenshot_failed",
            extra={"reason": exc.reason, "created_by": admin.analyst_id},
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Reference screenshot capture failed",
        ) from exc
    if not rendered.screenshot:
        logger.warning(
            "reference_screenshot_missing",
            extra={"created_by": admin.analyst_id},
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Browser service did not return a screenshot",
        )
    try:
        screenshot_path = store.save(rendered.screenshot)
    except ReferenceStoreError as exc:
        logger.warning(
            "reference_screenshot_rejected",
            extra={"reason": exc.reason, "created_by": admin.analyst_id},
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Reference screenshot could not be stored",
        ) from exc

    page = ReferencePage(
        brand=payload.brand,
        login_url=payload.login_url,
        allowed_domains=payload.allowed_domains,
        screenshot_path=screenshot_path,
    )
    db.add(page)
    db.commit()
    db.refresh(page)
    logger.info(
        "reference_page_created",
        extra={
            "page_id": page.page_id,
            "brand": page.brand,
            "allowed_domain_count": len(payload.allowed_domains),
            "created_by": admin.analyst_id,
        },
    )
    return _to_out(page)
