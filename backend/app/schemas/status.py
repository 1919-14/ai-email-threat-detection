from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel

DependencyState = Literal["ok", "unavailable", "not_configured"]


class StatusOut(BaseModel):
    status: Literal["ok", "degraded"]
    version: str
    dependencies: dict[str, DependencyState]
    account_count: int
    last_sync: datetime | None
