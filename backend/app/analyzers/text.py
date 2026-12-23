"""Model-driven text analyzer with typed-question evidence.

The score comes from the configured :class:`TextModel` (bundled TF-IDF baseline
by default; Laya when ``TEXT_MODEL_BACKEND=laya``). Subject + plain-text body
is chunked to the model's context limit and aggregated by max. Laya's typed
questions (is_spam, is_phishing, category, urgency, credential_request) become
evidence items alongside the rule heuristics, which stay as supplementary
zero-weight findings so they cannot override the model score.

Failure contract: a missing/unusable model or an inference error returns a
``failed`` verdict (label ``incomplete``) so the risk scorer flags the report
INCOMPLETE - never a clean/safe result.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import ClassVar

from app.analyzers.base import Analyzer, Finding, clamp_score, failed_verdict, make_verdict
from app.analyzers.context import EmailContext
from app.analyzers.registry import register_analyzer
from app.analyzers.text_model import (
    TextModel,
    TextModelError,
    TextModelUnavailable,
    TextPrediction,
    load_configured_text_model,
    predict_text,
)
from app.core.config import get_settings
from app.core.sanitize import plain_text_body
from app.intel.headers import analyze_headers
from app.schemas.verdict import EvidenceSeverity, ModuleName, Verdict

MODEL_VERSION = "text-model-v0"
MAX_MATCHES_PER_RULE = 5
SUSPICIOUS_SCORE = 0.3
MALICIOUS_SCORE = 0.75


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


def _probability_severity(probability: float) -> EvidenceSeverity:
    if probability >= MALICIOUS_SCORE:
        return "high"
    if probability >= SUSPICIOUS_SCORE:
        return "medium"
    if probability > 0.0:
        return "low"
    return "info"


def _score_severity(score: float) -> EvidenceSeverity:
    """Severity aligned with the verdict label bands (clean/suspicious/malicious)."""
    if score >= MALICIOUS_SCORE:
        return "high"
    if score >= SUSPICIOUS_SCORE:
        return "medium"
    return "info"


_AUTH_CODES: tuple[tuple[str, str], ...] = (
    ("header_auth_spf", "spf"),
    ("header_auth_dkim", "dkim"),
    ("header_auth_dmarc", "dmarc"),
)
_FAILED_AUTH = {"fail", "softfail", "permerror", "temperror"}
_WEAK_AUTH = {"none", "neutral", "policy"}


def _header_findings(raw_headers: str) -> list[Finding]:
    """SPF/DKIM/DMARC and suspicious Received notes as zero-weight evidence."""
    if not raw_headers:
        return []
    analysis = analyze_headers(raw_headers)
    findings: list[Finding] = []
    for code, mechanism in _AUTH_CODES:
        value = getattr(analysis.auth, mechanism)
        if value is None:
            continue
        if value in _FAILED_AUTH:
            severity: EvidenceSeverity = "high"
        elif value in _WEAK_AUTH:
            severity = "medium"
        else:
            severity = "info"
        findings.append(
            Finding(
                code=code,
                severity=severity,
                detail=f"{mechanism}={value}",
                weight=0.0,
            )
        )
    for anomaly in analysis.anomalies[:3]:
        severity = "medium" if anomaly.code == "header_chain_mismatch" else "low"
        findings.append(
            Finding(
                code=anomaly.code,
                severity=severity,
                detail=anomaly.detail,
                weight=0.0,
            )
        )
    return findings


def _signal_findings(prediction: TextPrediction) -> list[Finding]:
    """Turn Laya typed-question answers into zero-weight evidence items."""
    signals = prediction.signals
    if signals is None:
        return []
    findings: list[Finding] = []

    def add_score(code: str, label: str, value: float | None) -> None:
        if value is None:
            return
        findings.append(
            Finding(
                code=code,
                severity=_probability_severity(value),
                detail=f"{label}={value:.4f}",
                weight=0.0,
            )
        )

    add_score("text_q_is_spam", "p(is_spam)", signals.is_spam)
    add_score("text_q_is_phishing", "p(is_phishing)", signals.is_phishing)
    category = signals.category
    if isinstance(category, str) and category:
        probabilities = signals.category_probabilities or {}
        confidence = probabilities.get(category)
        detail = f"category={category}"
        if isinstance(confidence, (int, float)):
            detail += f" (p={float(confidence):.4f})"
            severity: EvidenceSeverity = (
                _probability_severity(float(confidence))
                if category in {"spam", "phishing"}
                else "info"
            )
        else:
            severity = "medium" if category in {"spam", "phishing"} else "info"
        findings.append(
            Finding(code="text_q_category", severity=severity, detail=detail, weight=0.0)
        )
    add_score("text_q_urgency", "urgency", signals.urgency)
    add_score("text_q_credential_request", "p(credential_request)", signals.credential_request)
    return findings


@register_analyzer
class TextAnalyzer(Analyzer):
    """Chunked text-model scoring with typed-question and rule evidence."""

    module: ClassVar[ModuleName] = "text"
    model_version: ClassVar[str] = MODEL_VERSION

    def __init__(self, model: TextModel | None = None) -> None:
        self._model = model

    def _get_model(self) -> TextModel:
        if self._model is None:
            self._model = load_configured_text_model()
        return self._model

    @staticmethod
    def _unavailable_version() -> str:
        try:
            backend = get_settings().text_model_backend.strip().lower()
        except Exception:
            backend = ""
        return (f"{backend or 'text'}-unavailable")[:60]

    def analyze(self, email: EmailContext) -> Verdict:
        try:
            model = self._get_model()
        except TextModelUnavailable as exc:
            return failed_verdict(
                self.module,
                "text_model_unavailable",
                f"Text model unavailable: {exc}",
                model_version=self._unavailable_version(),
            )
        model_version = model.model_version
        body = plain_text_body(email.body) or ""
        subject = (email.subject or "").strip()
        text = f"{subject}\n\n{body}".strip() if subject else body.strip()
        if not text:
            return make_verdict(self.module, [], model_version=model_version, skipped=True)

        try:
            prediction = predict_text(model, text)
        except TextModelError as exc:
            code = (
                "text_model_unavailable"
                if isinstance(exc, TextModelUnavailable)
                else "text_model_inference_error"
            )
            return failed_verdict(
                self.module,
                code,
                f"Text model failed: {exc}",
                model_version=model_version,
            )

        score = clamp_score(prediction.p_malicious)
        version = prediction.model_version or model_version
        findings: list[Finding] = [
            Finding(
                code="text_model_score",
                severity=_score_severity(score),
                detail=(f"P(malicious)={score:.4f} model={version} chunks={prediction.chunks}"),
                weight=score,
            )
        ]
        findings.extend(_signal_findings(prediction))

        # SPF/DKIM/DMARC results and suspicious Received chains stay zero-weight evidence.
        findings.extend(_header_findings(email.raw_headers))

        # Heuristic rules stay as zero-weight supporting evidence only.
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
                    weight=0.0,
                )
            )
        return make_verdict(self.module, findings, model_version=version)
