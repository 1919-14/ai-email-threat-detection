from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

AccountProvider = Literal["gmail", "imap", "eml"]
AccountAuthType = Literal["password", "oauth", "none"]


class AccountCreate(BaseModel):
    provider: AccountProvider
    address: str = Field(min_length=1, max_length=320)
    auth_type: AccountAuthType = "password"
    secret: str | None = Field(default=None, max_length=4096)

    @field_validator("address")
    @classmethod
    def _strip_address(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("address must not be blank")
        return cleaned


class AccountOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    account_id: int
    provider: str
    address: str
    auth_type: str
    last_sync: datetime | None
    status: str
    has_secret: bool


class AccountSyncOut(BaseModel):
    account_id: int
    status: str
