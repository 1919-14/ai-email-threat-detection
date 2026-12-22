"""Rule-based v0 text analyzer: keyword, urgency and credential-request heuristics.

This is the ``rules-v0`` baseline described in docs/04_modules.md. The Laya
encoder model replaces the scoring in Phase 5 behind the same Analyzer
contract; until then these rules must be honest about being simple heuristics.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import ClassVar

from app.analyzers.base import Analyzer, Finding, make_verdict
from app.analyzers.context import EmailContext
from app.analyzers.registry import register_analyzer
from app.schemas.verdict import EvidenceSeverity, ModuleName, Verdict

MODEL_VERSION = "rules-v0"
MAX_MATCHES_PER_RULE = 5


@dataclass(frozen=True)
class _TextRule:
    code: str
    severity: EvidenceSeverity
    weight: float
    patterns: tuple[re.Pattern[str], ...]


def _compile(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(pattern, re.IGNORECASE) for pattern in patterns)


_TEXT_RULES: tuple[_TextRule, ...] = (
    _TextRule(
        code="text_urgency_language",
        severity="medium",
        weight=0.25,
        patterns=_compile(
            r"\bact now\b",
            r"\bact immediately\b",
            r"\bimmediately\b",
            r"\burgent(?:ly)?\b",
            r"\bfinal (?:notice|warning)\b",
            r"\blast (?:chance|warning)\b",
            r"\bwithin \d+ (?:hours?|minutes?|days?)\b",
            r"\bexpires? (?:today|soon|in \d+)\b",
            r"\btime[- ]sensitive\b",
            r"\bdon'?t delay\b",
        ),
    ),
    _TextRule(
        code="text_credential_request",
        severity="high",
        weight=0.40,
        patterns=_compile(
            r"\bpassword\b",
            r"\bpasscode\b",
            r"\bone[- ]time (?:code|password|pin)\b",
            r"\botp\b",
            r"\b2fa\b",
            r"\bcredit card\b",
            r"\bcard (?:number|cvv|details)\b",
            r"\bsocial security\b",
            r"\bssn\b",
            r"\bsign[- ]?in (?:here|now)\b",
            r"\blog[- ]?in (?:here|now)\b",
            (
                r"\bclick (?:here|the link|below) to "
                r"(?:verify|confirm|reset|unlock|sign[- ]?in|log[- ]?in)\b"
            ),
            (
                r"\b(?:verify|confirm|update) your "
                r"(?:account|identity|email|details|information|payment|billing)\b"
            ),
            r"\bverify your (?:password|credentials)\b",
        ),
    ),
    _TextRule(
        code="text_financial_lure",
        severity="medium",
        weight=0.30,
        patterns=_compile(
            r"\binvoice\b",
            r"\bwire transfer\b",
            r"\bbank transfer\b",
            r"\bgift cards?\b",
            r"\bbitcoin\b",
            r"\bcrypto(?:currency)?\b",
            r"\brefund\b",
            r"\btax (?:refund|return)\b",
            r"\bpayment (?:failed|declined|pending|overdue)\b",
            r"\boverdue (?:payment|invoice)\b",
            r"\boutstanding balance\b",
            r"\bclaim your (?:prize|reward|refund)\b",
        ),
    ),
    _TextRule(
        code="text_threat_language",
        severity="high",
        weight=0.35,
        patterns=_compile(
            (
                r"\baccount (?:will be |has been |was )?"
                r"(?:suspended|closed|deleted|terminated|locked|restricted)\b"
            ),
            r"\blegal action\b",
            r"\bpenalt(?:y|ies)\b",
            r"\bfees? (?:will be )?(?:charged|applied)\b",
            r"\bpermanently (?:delete|close|suspend)\b",
            r"\bcooperate with (?:law enforcement|authorities)\b",
            r"\bsuspend(?:ed|ing)? your (?:account|access|service)\b",
        ),
    ),
)


def _match_rule(rule: _TextRule, text: str) -> list[str]:
    """Return the distinct rule fragments that matched, in tuple order."""
    matches: list[str] = []
    for pattern in rule.patterns:
        found = pattern.search(text)
        if found is None:
            continue
        matched = " ".join(found.group(0).split()).lower()
        if matched not in matches:
            matches.append(matched)
        if len(matches) >= MAX_MATCHES_PER_RULE:
            break
    return matches


@register_analyzer
class TextAnalyzer(Analyzer):
    """v0 keyword/urgency rules over subject + decoded body text."""

    module: ClassVar[ModuleName] = "text"
    model_version: ClassVar[str] = MODEL_VERSION

    def analyze(self, email: EmailContext) -> Verdict:
        text = f"{email.subject}\n{email.body}".strip()
        if not text:
            return make_verdict(self.module, [], model_version=MODEL_VERSION, skipped=True)

        findings: list[Finding] = []
        for rule in _TEXT_RULES:
            matched = _match_rule(rule, text)
            if not matched:
                continue
            detail = "matched: " + ", ".join(matched)
            if len(matched) >= MAX_MATCHES_PER_RULE:
                detail += " (first matches shown)"
            findings.append(
                Finding(
                    code=rule.code,
                    severity=rule.severity,
                    detail=detail,
                    weight=rule.weight,
                )
            )
        return make_verdict(self.module, findings, model_version=MODEL_VERSION)
