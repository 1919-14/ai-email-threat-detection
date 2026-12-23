"""Deterministic page-source analysis with optional Laya code classifier.

Only extracted snippets (forms, hidden iframes, suspicious script fragments,
title) are kept or passed to a classifier; the whole page is never sent to an
LLM or code model. HTML is parsed as untrusted text and never executed.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Protocol
from urllib.parse import urljoin, urlsplit

from app.analyzers.link_checks import registrable_domain
from app.schemas.verdict import EvidenceSeverity

logger = logging.getLogger(__name__)

MAX_HTML_CHARS = 2_000_000
MAX_SCRIPT_CHARS = 100_000
MAX_SNIPPETS = 10
MAX_SNIPPET_CHARS = 400
DEFAULT_CLASSIFIER_THRESHOLD = 0.7

_SCRIPT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("eval", re.compile(r"\beval\s*\(", re.IGNORECASE)),
    ("atob", re.compile(r"\batob\s*\(", re.IGNORECASE)),
    ("unescape", re.compile(r"\bunescape\s*\(", re.IGNORECASE)),
    ("fromCharCode", re.compile(r"String\.fromCharCode\s*\(", re.IGNORECASE)),
    ("document.write", re.compile(r"document\.write\s*\(", re.IGNORECASE)),
    ("window.location", re.compile(r"window\.location\b", re.IGNORECASE)),
    ("new Function", re.compile(r"\bnew\s+Function\s*\(", re.IGNORECASE)),
    ("decodeURIComponent", re.compile(r"\bdecodeURIComponent\s*\(", re.IGNORECASE)),
    ("long-base64", re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")),
)
_HEX_ESCAPES = re.compile(r"\\x[0-9a-fA-F]{2}")
_UNICODE_ESCAPES = re.compile(r"\\u[0-9a-fA-F]{4}")
_TIMER_STRING = re.compile(r"\bset(?:Timeout|Interval)\s*\(\s*['\"]", re.IGNORECASE)


@dataclass(frozen=True)
class SourceFinding:
    code: str
    severity: EvidenceSeverity
    weight: float
    detail: str


@dataclass(frozen=True)
class FormInfo:
    action: str
    method: str
    password_fields: int


@dataclass(frozen=True)
class SourceFeatures:
    title: str = ""
    forms: tuple[FormInfo, ...] = ()
    password_fields: int = 0
    external_form_actions: tuple[str, ...] = ()
    hidden_iframes: int = 0
    obfuscation_signals: tuple[str, ...] = ()
    script_count: int = 0
    script_sources: tuple[str, ...] = ()


@dataclass(frozen=True)
class SourceAnalysis:
    features: SourceFeatures
    findings: tuple[SourceFinding, ...] = field(default_factory=tuple)
    snippets: tuple[str, ...] = ()
    classifier_score: float | None = None
    model_version: str = "source-rules-v1"


class CodeClassifier(Protocol):
    model_version: str

    def classify(self, snippet: str) -> float | None: ...


def _shorten(value: str, limit: int = 200) -> str:
    compact = " ".join(value.split())
    return compact if len(compact) <= limit else compact[: limit - 3] + "..."


def _is_hidden_iframe(attrs: dict[str, str]) -> bool:
    if "hidden" in attrs:
        return True
    style = attrs.get("style", "").lower().replace(" ", "")
    if "display:none" in style or "visibility:hidden" in style:
        return True
    for key in ("width", "height"):
        raw = attrs.get(key, "").strip().lower().rstrip("px")
        if raw.isdigit() and int(raw) <= 2:
            return True
    return False


class _SourceHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self._in_title = False
        self.forms: list[dict[str, object]] = []
        self._form_stack: list[dict[str, object]] = []
        self.password_fields = 0
        self.hidden_iframes = 0
        self.script_count = 0
        self.script_sources: list[str] = []
        self.scripts: list[str] = []
        self._in_script = False
        self._script_parts: list[str] = []
        self._script_chars = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): (value or "") for key, value in attrs}
        tag = tag.lower()
        if tag == "title":
            self._in_title = True
        elif tag == "form":
            form: dict[str, object] = {
                "action": attributes.get("action", ""),
                "method": (attributes.get("method") or "get").lower(),
                "password_fields": 0,
            }
            self.forms.append(form)
            self._form_stack.append(form)
        elif tag == "input":
            input_type = (attributes.get("type") or "text").lower()
            if input_type == "password":
                self.password_fields += 1
                if self._form_stack:
                    current = self._form_stack[-1]
                    existing = current.get("password_fields")
                    current["password_fields"] = (existing if isinstance(existing, int) else 0) + 1
        elif tag == "iframe":
            if _is_hidden_iframe(attributes):
                self.hidden_iframes += 1
        elif tag == "script":
            self.script_count += 1
            source = attributes.get("src", "").strip()
            if source:
                self.script_sources.append(source[:500])
            self._in_script = True
            self._script_parts = []
            self._script_chars = 0

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_data(self, data: str) -> None:
        if self._in_title and len(self.title_parts) < 20:
            self.title_parts.append(data)
        if self._in_script and self._script_chars < MAX_SCRIPT_CHARS:
            piece = data[: MAX_SCRIPT_CHARS - self._script_chars]
            self._script_parts.append(piece)
            self._script_chars += len(piece)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
        elif tag == "form":
            if self._form_stack:
                self._form_stack.pop()
        elif tag == "script" and self._in_script:
            self.scripts.append("".join(self._script_parts))
            self._in_script = False
            self._script_parts = []


def _external_form_action(action: str, base_url: str) -> str | None:
    raw = action.strip()
    if not raw or raw.startswith("#"):
        return None
    lowered = raw.lower()
    if lowered.startswith(("javascript:", "data:", "vbscript:")):
        return raw[:200]
    try:
        resolved = urljoin(base_url, raw)
        action_parts = urlsplit(resolved)
        base_parts = urlsplit(base_url)
    except ValueError:
        return raw[:200]
    if (action_parts.scheme or "").lower() not in {"http", "https"}:
        return raw[:200]
    action_host = (action_parts.hostname or "").lower().rstrip(".")
    base_host = (base_parts.hostname or "").lower().rstrip(".")
    if not action_host:
        return None
    if not base_host:
        return resolved[:300]
    action_domain = registrable_domain(action_host)
    base_domain = registrable_domain(base_host)
    same_host = action_host == base_host
    same_site = bool(action_domain and base_domain and action_domain == base_domain)
    if same_host or same_site:
        return None
    return resolved[:300]


def _obfuscation_signals(scripts: Sequence[str]) -> tuple[str, ...]:
    joined = "\n".join(scripts)
    signals: list[str] = []
    for name, pattern in _SCRIPT_PATTERNS:
        if pattern.search(joined):
            signals.append(name)
    if len(_HEX_ESCAPES.findall(joined)) >= 4:
        signals.append("hex-escapes")
    if len(_UNICODE_ESCAPES.findall(joined)) >= 2:
        signals.append("unicode-escapes")
    if _TIMER_STRING.search(joined):
        signals.append("timer-string")
    return tuple(signals)


def _extract_snippets(features: SourceFeatures, scripts: Sequence[str]) -> tuple[str, ...]:
    snippets: list[str] = []
    if features.title:
        snippets.append(_shorten(f"title: {features.title}", MAX_SNIPPET_CHARS))
    for form in features.forms[:4]:
        action = _shorten(form.action or "(same page)", 200)
        snippets.append(
            _shorten(
                f"form method={form.method} action={action} password_fields={form.password_fields}"
                + (" [external action]" if form.action in features.external_form_actions else ""),
                MAX_SNIPPET_CHARS,
            )
        )
    if features.hidden_iframes:
        snippets.append(f"hidden iframe count={features.hidden_iframes}")
    for script in scripts:
        if not script.strip():
            continue
        snippets.append(_shorten(f"script: {script}", MAX_SNIPPET_CHARS))
        if len(snippets) >= MAX_SNIPPETS:
            break
    return tuple(snippets[:MAX_SNIPPETS])


def analyze_source(
    html: str,
    base_url: str,
    *,
    code_classifier: CodeClassifier | None = None,
    classifier_threshold: float = DEFAULT_CLASSIFIER_THRESHOLD,
) -> SourceAnalysis:
    """Extract forms/frames/script signals and deterministic findings from HTML."""
    text = (html or "")[:MAX_HTML_CHARS]
    parser = _SourceHTMLParser()
    if text:
        try:
            parser.feed(text)
            parser.close()
        except Exception as exc:
            logger.info("source_html_parse_error", extra={"error_type": type(exc).__name__})

    forms: list[FormInfo] = []
    external_actions: list[str] = []
    for raw_form in parser.forms:
        action = str(raw_form.get("action") or "").strip()
        raw_password_count = raw_form.get("password_fields")
        password_fields = raw_password_count if isinstance(raw_password_count, int) else 0
        external = _external_form_action(action, base_url)
        if external and external not in external_actions:
            external_actions.append(external)
        forms.append(
            FormInfo(
                action=action[:500],
                method=str(raw_form.get("method") or "get")[:20],
                password_fields=password_fields,
            )
        )
    title = _shorten("".join(parser.title_parts), 200)
    obfuscation = _obfuscation_signals(parser.scripts)
    features = SourceFeatures(
        title=title,
        forms=tuple(forms),
        password_fields=parser.password_fields,
        external_form_actions=tuple(external_actions),
        hidden_iframes=parser.hidden_iframes,
        obfuscation_signals=obfuscation,
        script_count=parser.script_count,
        script_sources=tuple(parser.script_sources[:10]),
    )
    snippets = _extract_snippets(features, parser.scripts)

    findings: list[SourceFinding] = []
    if features.password_fields:
        severity: EvidenceSeverity = "medium" if external_actions else "low"
        findings.append(
            SourceFinding(
                code="link_source_password_form",
                severity=severity,
                weight=0.2,
                detail=f"{features.password_fields} password field(s) on page",
            )
        )
    if features.external_form_actions:
        joined = ", ".join(_shorten(item, 120) for item in features.external_form_actions[:3])
        findings.append(
            SourceFinding(
                code="link_source_external_form_action",
                severity="high",
                weight=0.55,
                detail=f"external form action(s): {joined}",
            )
        )
        if features.password_fields:
            findings.append(
                SourceFinding(
                    code="link_source_credential_exfiltration",
                    severity="high",
                    weight=0.65,
                    detail=f"password form submits to external host: {joined}",
                )
            )
    if features.hidden_iframes:
        findings.append(
            SourceFinding(
                code="link_source_hidden_iframe",
                severity="medium",
                weight=0.3,
                detail=f"{features.hidden_iframes} hidden iframe(s)",
            )
        )
    if features.obfuscation_signals:
        findings.append(
            SourceFinding(
                code="link_source_obfuscated_js",
                severity="high",
                weight=0.45,
                detail="obfuscation signals: " + ", ".join(features.obfuscation_signals),
            )
        )

    classifier_score: float | None = None
    model_version = "source-rules-v1"
    if code_classifier is not None and snippets:
        scores: list[float] = []
        for snippet in snippets:
            try:
                probability = code_classifier.classify(snippet)
            except Exception as exc:
                logger.info(
                    "source_code_classifier_error", extra={"error_type": type(exc).__name__}
                )
                probability = None
            if probability is None:
                continue
            try:
                numeric = float(probability)
            except (TypeError, ValueError):
                continue
            if 0.0 <= numeric <= 1.0:
                scores.append(numeric)
        if scores:
            classifier_score = max(scores)
            model_version = f"source-rules-v1+{getattr(code_classifier, 'model_version', 'code')}"
            if classifier_score >= classifier_threshold:
                severity = "high" if classifier_score >= 0.85 else "medium"
                findings.append(
                    SourceFinding(
                        code="link_source_code_classifier",
                        severity=severity,
                        weight=min(0.5, max(0.2, classifier_score * 0.45)),
                        detail=f"p_code={classifier_score:.4f} snippets={len(scores)}",
                    )
                )

    return SourceAnalysis(
        features=features,
        findings=tuple(findings),
        snippets=snippets,
        classifier_score=classifier_score,
        model_version=model_version,
    )


CODE_QUESTIONS: dict[str, dict[str, object]] = {
    "is_phishing_page_code": {
        "type": "noul",
        "instructions": (
            "Does this extracted snippet of HTML or JavaScript look like a phishing "
            "credential-harvesting page, obfuscated redirect or fake login form?"
        ),
        "criteria": {
            "false": "ordinary benign page code",
            "true": "phishing, credential stealing, hidden redirect or obfuscated malicious code",
        },
    }
}


class LayaCodeClassifier:
    """Optional Laya typed-question classifier over extracted source snippets."""

    model_version = "laya-code-0.6.0"

    def __init__(self, model_path: str | None = None) -> None:
        self._model_path = model_path
        self._agent: Any | None = None
        self._failed = False

    def _path(self) -> str:
        if self._model_path:
            return self._model_path
        try:
            from app.core.config import get_settings

            configured = get_settings().text_model_path
        except Exception:
            configured = ""
        return configured or "convaiinnovations/laya"

    def classify(self, snippet: str) -> float | None:
        if self._failed or not snippet:
            return None
        try:
            if self._agent is None:
                import laya

                self._agent = laya.Agent(self._path())
            result = self._agent.predict(snippet, CODE_QUESTIONS)
            answer = result["answers"]["is_phishing_page_code"]
            if answer.get("abstention") == "abstained":
                return None
            score = float(answer["noul"])
        except Exception as exc:
            logger.info(
                "laya_code_classifier_unavailable", extra={"error_type": type(exc).__name__}
            )
            self._failed = True
            return None
        return min(1.0, max(0.0, score))


__all__ = [
    "CODE_QUESTIONS",
    "DEFAULT_CLASSIFIER_THRESHOLD",
    "MAX_HTML_CHARS",
    "MAX_SNIPPETS",
    "FormInfo",
    "LayaCodeClassifier",
    "SourceAnalysis",
    "SourceFeatures",
    "SourceFinding",
    "analyze_source",
]
