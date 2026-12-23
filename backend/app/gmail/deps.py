"""FastAPI dependency for Gmail connection service (overridable in tests)."""

from __future__ import annotations

from fastapi import Depends
from sqlalchemy.orm import Session

from app.db.base import get_db
from app.gmail.service import GmailConnectionService
from app.google.oauth import GoogleOAuthClient, get_google_oauth_client


def get_gmail_connection_service(
    db: Session = Depends(get_db),
    oauth_client: GoogleOAuthClient = Depends(get_google_oauth_client),
) -> GmailConnectionService:
    return GmailConnectionService(db, oauth_client=oauth_client)
