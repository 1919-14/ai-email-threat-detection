"""Risk scoring from analyzer verdicts (docs/04_modules)."""

from __future__ import annotations

from app.scoring.risk import (
    BRAND_CLONE_EVIDENCE_CODES,
    VIRUSTOTAL_EVIDENCE_CODE,
    ModuleContribution,
    RiskOverrides,
    RiskScorer,
    ScoreResult,
    extract_overrides,
    risk_level_for,
)

__all__ = [
    "BRAND_CLONE_EVIDENCE_CODES",
    "VIRUSTOTAL_EVIDENCE_CODE",
    "ModuleContribution",
    "RiskOverrides",
    "RiskScorer",
    "ScoreResult",
    "extract_overrides",
    "risk_level_for",
]
