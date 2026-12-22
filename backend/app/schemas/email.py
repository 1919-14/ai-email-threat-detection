from __future__ import annotations

from pydantic import BaseModel


class EmailUploadOut(BaseModel):
    email_id: int
    account_id: int
    message_id: str
    message_hash: str
    status: str
    duplicate: bool
    parse_error: str | None = None
