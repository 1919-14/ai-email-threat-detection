"""Aggregate all diagram builders for generate_diagrams.py."""

from __future__ import annotations

from diagram_kit import Diagram
from diagram_specs_core import (
    architecture_overview,
    dfd_context,
    dfd_level1,
    dfd_level1_actions,
    dfd_level2,
    dfd_level2_1,
    dfd_level2_2,
    dfd_level2_3,
    flowchart_full,
)
from diagram_specs_uml import (
    activity_1,
    activity_2,
    class_1,
    class_2,
    er_canonical,
    er_conceptual,
    sequence_1,
    sequence_2,
    use_case,
    use_case_detail,
)


def flowchart_1() -> Diagram:
    d = Diagram(
        1600,
        1116,
        "System Flowchart (1 of 2) - ingest, parse and four independent analyzers",
        "Sources -> API/worker -> parser/context -> trusted-sender shortcut or four analyzers -> verdicts",
        badge="Flowchart 1 of 2",
    )
    sources = [
        (
            "gmail",
            35,
            "Google OAuth + Gmail API + Pub/Sub",
            ["full/incremental sync; watch renewal; scopes limited"],
            "green",
        ),
        (
            "eml",
            420,
            "Analyse custom mail (.eml)",
            ["sidebar dialog; per-user upload account; sanitised"],
            "slate",
        ),
        (
            "imap",
            805,
            "Read-only IMAP / EML folder",
            ["legacy connectors; BODY.PEEK leaves mail unread"],
            "slate",
        ),
        (
            "mock",
            1190,
            "Offline simulator",
            ["mock-google + mock-groq; no real tokens or mail"],
            "cyan",
        ),
    ]
    for nid, x, title, lines, tone in sources:
        d.node(
            nid, x, 155, 375, 110, title, lines, tone=tone, title_size=18, body_size=13
        )
    d.node(
        "api",
        85,
        315,
        600,
        105,
        "FastAPI API (JWT admin|user, tenant scoped)",
        ["OAuth start/callback/exchange; Gmail connect; explicit mailbox APIs"],
        tone="navy",
        title_size=19,
        body_size=13,
    )
    d.node(
        "worker",
        765,
        315,
        600,
        105,
        "Redis 7 + Celery worker/beat",
        ["enqueue sync/analyze tasks; periodic sync + Gmail watch renewal"],
        tone="teal",
        title_size=19,
        body_size=13,
    )
    for nid, *_ in sources:
        d.edge(nid, "api" if nid in {"gmail", "eml"} else "worker", color="slate")
    d.edge("api", "worker", "Celery job", color="teal")
    d.node(
        "parser",
        380,
        465,
        840,
        100,
        "EmailParser -> EmailContext",
        [
            "plain text (HTML stripped), links, attachments, auth headers, sender IP + GeoLite2"
        ],
        tone="slate",
        title_size=20,
        body_size=14,
    )
    d.edge(
        "worker",
        "parser",
        "parse/extract",
        color="teal",
        src_anchor="b",
        dst_anchor="t",
    )
    d.node(
        "trust",
        260,
        620,
        560,
        110,
        "Trusted sender allowlist match?",
        ["per-user exact email or domain/subdomain; never look-alikes"],
        tone="amber",
        kind="diamond",
        title_size=18,
        body_size=13,
    )
    d.edge("parser", "trust", color="amber")
    d.node(
        "bypass",
        940,
        625,
        460,
        100,
        "Trusted bypass: skipped verdicts",
        ["complete risk 0/low report; Special Queue; no heavy AI"],
        tone="green",
        title_size=18,
        body_size=13,
    )
    d.edge("trust", "bypass", "yes", color="green", src_anchor="r", dst_anchor="l")
    analyzers = [
        (
            "text",
            35,
            "TextAnalyzer",
            [
                "TF-IDF baseline / optional Laya",
                "SPF/DKIM/DMARC + sender geo",
                "lexical rules + caps",
            ],
            "navy",
        ),
        (
            "link",
            420,
            "LinkAnalyzer",
            [
                "SSRF-safe DNS/RDAP/TLS",
                "sandboxed render + brand visual",
                "optional bounded Groq agent",
            ],
            "teal",
        ),
        (
            "image",
            805,
            "ImageAnalyzer",
            [
                "magic/extension/signature",
                "appended/embedded payload",
                "metadata/SVG/bomb guard",
            ],
            "violet",
        ),
        (
            "document",
            1190,
            "DocumentAnalyzer",
            ["PDF/Office/YARA/EICAR", "hash-only VirusTotal", "no-network sandbox"],
            "red",
        ),
    ]
    for nid, x, title, lines, tone in analyzers:
        d.node(
            nid, x, 765, 375, 200, title, lines, tone=tone, title_size=20, body_size=14
        )
    d.edge("trust", "text", "no: fan out", color="navy", src_anchor="b", dst_anchor="t")
    d.path([(390, 845), (615, 845)], color="teal", arrow=True)
    d.path([(775, 845), (1000, 845)], color="violet", arrow=True)
    d.node(
        "next",
        430,
        1010,
        740,
        55,
        "Verdicts -> RiskScorer -> report -> route (slide 9)",
        [],
        tone="dark",
        kind="pill",
        title_size=17,
    )
    for nid, *_ in analyzers:
        d.edge(nid, "next", color="slate")
    d.edge(
        "bypass", "next", "low report", color="green", src_anchor="b", dst_anchor="r"
    )
    return d


__all__ = [
    "activity_1",
    "activity_2",
    "architecture_overview",
    "class_1",
    "class_2",
    "dfd_context",
    "dfd_level1",
    "dfd_level1_actions",
    "dfd_level2",
    "dfd_level2_1",
    "dfd_level2_2",
    "dfd_level2_3",
    "er_canonical",
    "er_conceptual",
    "flowchart_1",
    "flowchart_full",
    "sequence_1",
    "sequence_2",
    "use_case",
    "use_case_detail",
]
