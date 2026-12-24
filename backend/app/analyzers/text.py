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
# Legitimate notices often say "use your password to open the attached PDF".
# The classifier learned "password" as a strong credential-phishing signal, so
# this context-aware cap prevents a high score when the password is only for a
# locally attached protected document and no credential solicitation is present.
BENIGN_ATTACHMENT_SCORE_CAP = 0.25
# Daily transactional acknowledgements (receipts, shipping and itinerary notices)
# score high on the historical corpus because of words like order/payment. They
# stay low only when no risky wording/account-action pattern is present.
BENIGN_TRANSACTIONAL_SCORE_CAP = 0.25

_PASSWORD_OPEN_RE = re.compile(
    r"\b(?:use|enter|type|provide|supply)\s+(?:your\s+|the\s+)?password\s+"
    r"(?:to|for)\s+(?:open|unlock|view|read|access|decrypt)\b",
    re.IGNORECASE,
)
_PASSWORD_REQUIRED_RE = re.compile(
    r"\bpassword\s+(?:is\s+|will be\s+)?(?:required\s+)?(?:to|for)\s+"
    r"(?:open|unlock|view|read|access|decrypt)\b",
    re.IGNORECASE,
)
_PASSWORD_PROTECTED_RE = re.compile(
    r"\bpassword[- ]protected\s+(?:pdf|document|file|attachment|spreadsheet|workbook|zip)\b",
    re.IGNORECASE,
)
_ATTACHMENT_REFERENCE_RE = re.compile(
    r"\b(?:attached|attachment|enclosed|enclosure)\b|"
    r"\b(?:pdf|docx?|xlsx?|pptx?|zip)\s+(?:file|document|attachment)\b",
    re.IGNORECASE,
)
_DOCUMENT_SUFFIXES = frozenset({".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".zip"})
_CREDENTIAL_SOLICITATION_RE = re.compile(
    r"\b(?:verify|confirm|update|reset|change|validate|re-?enter|submit|send|share|"
    r"reply\s+with|email\s+us)\s+(?:us\s+|me\s+)?(?:your\s+|the\s+)?"
    r"(?:password|passcode|credentials?|pin|otp|2fa)\b|"
    r"\b(?:enter|type)\s+(?:your\s+)?password\s+(?:on|at|in|into)\s+"
    r"(?:the\s+)?(?:website|site|page|portal|link|form|window)\b|"
    r"\b(?:click|tap)\s+(?:here|the\s+link|the\s+button|below|this\s+link)\b|"
    r"\b(?:log\s*in|login|sign\s*in|authenticate)\s+"
    r"(?:here|now|to\s+your\s+account|with\s+your\s+password|using\s+your\s+password)\b|"
    r"\b(?:log\s*in|login|sign\s*in)\b[^.\n]{0,80}\bpassword\b|"
    r"\bpassword\b[^.\n]{0,80}\b(?:log\s*in|login|sign\s*in)\b|"
    r"\b(?:access|unlock|verify)\s+your\s+"
    r"(?:account|online\s+account|profile|wallet|bank(?:ing)?)\b",
    re.IGNORECASE,
)


_TRANSACTIONAL_ACK_RE = re.compile(
    r"\b(?:thank(?:s| you) for (?:your )?(?:recent )?(?:order|purchase|payment|booking)|"
    r"order confirmation|receipt for your payment|"
    r"your order\b[^.\n]{0,60}\b(?:has (?:been )?shipped|was shipped|is confirmed|confirmed)\b|"
    r"your (?:flight |travel )?itinerary (?:is )?confirm(?:ed|ation)\b|"
    r"your booking (?:is )?confirm(?:ed|ation)\b|"
    r"your (?:package|parcel) (?:was|has been) shipped)\b",
    re.IGNORECASE,
)
_ACCOUNT_ACTION_RE = re.compile(
    r"\b(?:verify (?:your )?(?:account|identity|email)|"
    r"confirm (?:your )?(?:account|identity|password)|"
    r"update (?:your )?(?:account|payment|billing|details)|"
    r"account (?:locked|suspended|closed|restricted)|"
    r"payment failed|could not be delivered|failed delivery|on hold|unusual activity|"
    r"sign[- ]?in|log[- ]?in|click here|act now|immediately)\b",
    re.IGNORECASE,
)


def _has_document_attachment(email: EmailContext) -> bool:
    for attachment in email.attachments:
        if attachment.is_inline_image:
            continue
        file_type = (attachment.file_type or "").lower()
        name = (attachment.file_name or "").lower()
        if file_type.startswith(("application/pdf", "application/msword", "application/vnd.")):
            return True
        if any(name.endswith(suffix) for suffix in _DOCUMENT_SUFFIXES):
            return True
    return False


def _password_protected_attachment_context(email: EmailContext, text: str) -> bool:
    """True for benign 'use your password to open the attached PDF' notices."""
    if _CREDENTIAL_SOLICITATION_RE.search(text):
        return False
    has_instruction = bool(
        _PASSWORD_OPEN_RE.search(text)
        or _PASSWORD_REQUIRED_RE.search(text)
        or _PASSWORD_PROTECTED_RE.search(text)
    )
    if not has_instruction:
        return False
    if "password" not in text.lower():
        return False
    return bool(_ATTACHMENT_REFERENCE_RE.search(text) or _has_document_attachment(email))


def _transactional_acknowledgement_context(text: str, *, has_risk_rule: bool) -> bool:
    """True for benign receipts/shipping/booking confirmations with no risky wording."""
    if has_risk_rule:
        return False
    if _CREDENTIAL_SOLICITATION_RE.search(text) or _ACCOUNT_ACTION_RE.search(text):
        return False
    return bool(_TRANSACTIONAL_ACK_RE.search(text))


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

        raw_score = clamp_score(prediction.p_malicious)
        benign_attachment = _password_protected_attachment_context(email, text)
        rule_matches: list[tuple[_TextRule, list[str]]] = []
        for rule in _TEXT_RULES:
            if benign_attachment and rule.code == "text_credential_request":
                continue
            matched = _match_rule(rule, text)
            if matched:
                rule_matches.append((rule, matched))
        benign_transactional = _transactional_acknowledgement_context(
            text, has_risk_rule=bool(rule_matches)
        )
        score = raw_score
        contexts: list[str] = []
        if benign_attachment and score > BENIGN_ATTACHMENT_SCORE_CAP:
            score = BENIGN_ATTACHMENT_SCORE_CAP
            contexts.append("password_protected_attachment")
        if benign_transactional and score > BENIGN_TRANSACTIONAL_SCORE_CAP:
            score = BENIGN_TRANSACTIONAL_SCORE_CAP
            contexts.append("transactional_acknowledgement")
        version = prediction.model_version or model_version
        detail = f"P(malicious)={score:.4f} model={version} chunks={prediction.chunks}"
        if score != raw_score and contexts:
            detail += f" raw_p={raw_score:.4f} context={'+'.join(contexts)}"
        findings: list[Finding] = [
            Finding(
                code="text_model_score",
                severity=_score_severity(score),
                detail=detail,
                weight=score,
            )
        ]
        if benign_attachment:
            findings.append(
                Finding(
                    code="text_password_protected_attachment",
                    severity="info",
                    detail=(
                        "Password refers to opening a protected attachment, "
                        "not to an account credential request"
                    ),
                    weight=0.0,
                )
            )
        if benign_transactional:
            findings.append(
                Finding(
                    code="text_transactional_acknowledgement",
                    severity="info",
                    detail=(
                        "Transactional confirmation wording with no credential, "
                        "urgency, threat or financial-lure signals"
                    ),
                    weight=0.0,
                )
            )
        findings.extend(_signal_findings(prediction))

        # SPF/DKIM/DMARC results and suspicious Received chains stay zero-weight evidence.
        findings.extend(_header_findings(email.raw_headers))

        # Heuristic rules stay as zero-weight supporting evidence only.
        for rule, matched in rule_matches:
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
