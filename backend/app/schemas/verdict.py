"""Verdict contract shared by all analyzers (docs/02_architecture)."""

from __future__ import annotations

import math
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

ModuleName = Literal["text", "link", "image", "document"]
VerdictStatus = Literal["ok", "partial", "failed", "skipped"]
EvidenceSeverity = Literal["info", "low", "medium", "high", "critical"]

VERDICT_MODULES: tuple[ModuleName, ...] = ("text", "link", "image", "document")


class EvidenceItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=1, max_length=80)
    severity: EvidenceSeverity
    detail: str = Field(default="", max_length=2000)


class Verdict(BaseModel):
    """One analyzer's structured result; scores are always clamped to 0..1."""

    model_config = ConfigDict(extra="forbid")

    module: ModuleName
    status: VerdictStatus
    label: str = Field(min_length=1, max_length=60)
    score: float = Field(ge=0.0, le=1.0)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    model_version: str = Field(default="rules-v0", min_length=1, max_length=80)
    duration_ms: int = Field(default=0, ge=0)

    @field_validator("score", mode="before")
    @classmethod
    def _clamp_score(cls, value: object) -> float:
        try:
            numeric = float(value)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ValueError("score must be a number") from exc
        if not math.isfinite(numeric):
            raise ValueError("score must be finite")
        return min(1.0, max(0.0, numeric))
