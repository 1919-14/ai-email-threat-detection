"""Analyzer base class, shared findings helpers and score utilities."""

from __future__ import annotations

import logging
import math
import time
from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass
from typing import ClassVar

from app.analyzers.context import EmailContext
from app.schemas.verdict import EvidenceItem, EvidenceSeverity, ModuleName, Verdict

logger = logging.getLogger(__name__)

MAX_EVIDENCE_ITEMS = 20
SUSPICIOUS_THRESHOLD = 0.3
MALICIOUS_THRESHOLD = 0.75


def clamp_score(value: float) -> float:
    """Clamp a score to the inclusive 0..1 range; non-finite values become 0."""
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(numeric):
        return 0.0
    return min(1.0, max(0.0, numeric))


def combine_weights(weights: Iterable[float]) -> float:
    """Risk-style combination: 1 - product(1 - w_i), clamped to 0..1."""
    remaining = 1.0
    for weight in weights:
        remaining *= 1.0 - clamp_score(weight)
    return clamp_score(1.0 - remaining)


def label_for_score(score: float) -> str:
    clamped = clamp_score(score)
    if clamped < SUSPICIOUS_THRESHOLD:
        return "clean"
    if clamped < MALICIOUS_THRESHOLD:
        return "suspicious"
    return "malicious"


@dataclass(frozen=True)
class Finding:
    code: str
    severity: EvidenceSeverity
    detail: str
    weight: float


MAX_GROUPED_DETAILS = 4


@dataclass
class _GroupedEntry:
    severity: EvidenceSeverity
    weight: float
    details: list[str]


class FindingAccumulator:
    """Collect per-item findings and collapse them into one Finding per code.

    A 50-link email should yield one crisp piece of evidence per problem code
    rather than 50 near-identical entries; the detail lists a few examples and
    the total count.
    """

    def __init__(self) -> None:
        self._order: list[str] = []
        self._entries: dict[str, _GroupedEntry] = {}

    def add(self, code: str, severity: EvidenceSeverity, weight: float, detail: str) -> None:
        capped = clamp_score(weight)
        entry = self._entries.get(code)
        if entry is None:
            self._order.append(code)
            self._entries[code] = _GroupedEntry(severity=severity, weight=capped, details=[detail])
            return
        entry.details.append(detail)
        # A later occurrence with a higher weight wins; severity follows it.
        if capped > entry.weight:
            entry.weight = capped
            entry.severity = severity

    def findings(self) -> list[Finding]:
        result: list[Finding] = []
        for code in self._order:
            entry = self._entries[code]
            shown = "; ".join(entry.details[:MAX_GROUPED_DETAILS])
            if len(entry.details) > MAX_GROUPED_DETAILS:
                shown += f"; (+{len(entry.details) - MAX_GROUPED_DETAILS} more)"
            if len(entry.details) > 1:
                shown = f"{len(entry.details)} item(s): {shown}"
            result.append(
                Finding(
                    code=code,
                    severity=entry.severity,
                    detail=shown[:2000],
                    weight=entry.weight,
                )
            )
        return result

    def __bool__(self) -> bool:
        return bool(self._order)


def failed_verdict(
    module: ModuleName,
    code: str,
    detail: str,
    *,
    model_version: str,
) -> Verdict:
    """A verdict for a module that could not complete its analysis."""
    return Verdict(
        module=module,
        status="failed",
        label="incomplete",
        score=0.0,
        evidence=[
            EvidenceItem(code=code, severity="high", detail=detail[:2000]),
        ],
        model_version=model_version,
    )


def make_verdict(
    module: ModuleName,
    findings: Iterable[Finding],
    *,
    model_version: str,
    partial: bool = False,
    skipped: bool = False,
) -> Verdict:
    """Build a Verdict from rule findings with clamped score and capped evidence."""
    if skipped:
        return Verdict(
            module=module,
            status="skipped",
            label="not_applicable",
            score=0.0,
            evidence=[],
            model_version=model_version,
        )
    items = list(findings)
    score = combine_weights(item.weight for item in items)
    evidence = [
        EvidenceItem(code=item.code, severity=item.severity, detail=item.detail[:2000])
        for item in items[:MAX_EVIDENCE_ITEMS]
    ]
    if len(items) > MAX_EVIDENCE_ITEMS:
        omitted = len(items) - MAX_EVIDENCE_ITEMS
        evidence.append(
            EvidenceItem(
                code="evidence_truncated",
                severity="info",
                detail=f"{omitted} additional finding(s) omitted",
            )
        )
    return Verdict(
        module=module,
        status="partial" if partial else "ok",
        label=label_for_score(score),
        score=score,
        evidence=evidence,
        model_version=model_version,
    )


class Analyzer(ABC):
    """Contract every analyzer module implements: analyze(email) -> Verdict."""

    module: ClassVar[ModuleName]
    model_version: ClassVar[str] = "rules-v0"

    @abstractmethod
    def analyze(self, email: EmailContext) -> Verdict:
        """Analyze ``email`` and return a structured verdict."""
        raise NotImplementedError

    def run(self, email: EmailContext) -> Verdict:
        """Execute :meth:`analyze`; crashes become a ``failed`` verdict, never raised."""
        started = time.perf_counter()
        try:
            verdict = self.analyze(email)
        except Exception as exc:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            logger.error(
                "analyzer_failed",
                extra={"analyzer_module": self.module, "error_type": type(exc).__name__},
            )
            return Verdict(
                module=self.module,
                status="failed",
                label="error",
                score=0.0,
                evidence=[
                    EvidenceItem(
                        code="analyzer_error",
                        severity="high",
                        detail=f"Analyzer raised {type(exc).__name__}",
                    )
                ],
                model_version=self.model_version,
                duration_ms=elapsed_ms,
            )
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return verdict.model_copy(
            update={
                "module": self.module,
                "duration_ms": elapsed_ms,
                "model_version": verdict.model_version or self.model_version,
            }
        )
