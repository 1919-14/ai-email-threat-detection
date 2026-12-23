"""Offline, CPU-only timing benchmark for the full analysis path (A15).

Runs parse -> link extraction/context build -> four analyzers -> risk scoring
in-process with no live rendering/keys. No database is needed.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from app.analyzers import create_analyzers
from app.analyzers.context import EmailAttachment, EmailContext, EmailLink
from app.extraction.filetype import detect_file_type
from app.extraction.links import extract_links
from app.parsing.parser import EmailParser, ParsedEmail
from app.scoring.risk import RiskScorer

DEFAULT_SAMPLE_NAMES: tuple[str, ...] = (
    "clean.eml",
    "spam.eml",
    "phishing-text.eml",
    "forged-headers.eml",
    "xss.eml",
)
A15_LIMIT_MS = 30_000.0


def build_context(parsed: ParsedEmail) -> EmailContext:
    extraction = extract_links(parsed.html_body, parsed.text_body, max_links=50)
    links = tuple(
        EmailLink(
            url=item.url,
            domain=item.domain,
            anchor_text=item.anchor_text,
            is_domain_mismatch=item.is_domain_mismatch,
        )
        for item in extraction.links
    )
    attachments = tuple(
        EmailAttachment(
            file_name=item.file_name,
            file_type=detect_file_type(item.data, item.content_type),
            sha256=item.sha256,
            size=item.size,
            is_inline_image=item.is_inline_image,
            data=item.data,
        )
        for item in parsed.attachments
    )
    return EmailContext(
        email_id=0,
        subject=parsed.subject or "",
        sender=parsed.sender,
        body=parsed.text_body or parsed.html_body or "",
        raw_headers=parsed.raw_headers,
        links=links,
        attachments=attachments,
    )


def benchmark_email(raw: bytes, *, name: str = "email") -> dict[str, Any]:
    started = time.perf_counter()
    parse_started = time.perf_counter()
    parsed = EmailParser().parse(raw)
    parse_ms = (time.perf_counter() - parse_started) * 1000.0

    context_started = time.perf_counter()
    context = build_context(parsed)
    context_ms = (time.perf_counter() - context_started) * 1000.0

    analyzers = create_analyzers()
    module_ms: dict[str, float] = {}
    verdicts = {}
    for module, analyzer in analyzers.items():
        module_started = time.perf_counter()
        verdicts[module] = analyzer.run(context)
        module_ms[module] = round((time.perf_counter() - module_started) * 1000.0, 2)

    score_started = time.perf_counter()
    score = RiskScorer().score(verdicts)
    score_ms = (time.perf_counter() - score_started) * 1000.0
    total_ms = (time.perf_counter() - started) * 1000.0
    return {
        "sample": name,
        "total_ms": round(total_ms, 2),
        "parse_ms": round(parse_ms, 2),
        "context_ms": round(context_ms, 2),
        "modules_ms": module_ms,
        "score_ms": round(score_ms, 2),
        "risk_score": float(score.risk_score),
        "risk_level": score.risk_level,
        "is_incomplete": score.is_incomplete,
        "module_statuses": {module: verdict.status for module, verdict in verdicts.items()},
        "within_a15_30s": total_ms <= A15_LIMIT_MS,
    }


def benchmark_samples(
    samples_dir: str | Path,
    names: tuple[str, ...] = DEFAULT_SAMPLE_NAMES,
) -> list[dict[str, Any]]:
    base = Path(samples_dir)
    results: list[dict[str, Any]] = []
    for name in names:
        path = base / name
        if not path.is_file():
            continue
        results.append(benchmark_email(path.read_bytes(), name=name))
    return results
