"""Versioned API router (`/api/v1`)."""

from __future__ import annotations

from fastapi import APIRouter

from app.api import (
    accounts,
    actions,
    allowlist,
    attachments,
    auth,
    emails,
    feedback,
    gmail,
    google_auth,
    health,
    reference_pages,
    remote_images,
    reports,
    send,
    soc,
    status,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(google_auth.router)
api_router.include_router(gmail.router)
api_router.include_router(accounts.router)
api_router.include_router(status.router)
api_router.include_router(emails.router)
api_router.include_router(attachments.router)
api_router.include_router(remote_images.router)
api_router.include_router(actions.router)
api_router.include_router(send.router)
api_router.include_router(allowlist.router)
api_router.include_router(soc.router)
api_router.include_router(reports.router)
api_router.include_router(feedback.router)
api_router.include_router(reference_pages.router)
