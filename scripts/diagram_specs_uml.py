"""Use-case, class, sequence, activity and ER diagrams for the current system."""

from __future__ import annotations

from diagram_kit import Diagram


def use_case() -> Diagram:
    d = Diagram(
        1800,
        1200,
        "Use Case Diagram - MailSketch consumer + SOC platform",
        "Roles: admin (owner/SOC only) and user (own mailbox only); Google and optional AI services are supporting actors",
        badge="Use cases",
    )
    d.region(230, 145, 570, 935, "Consumer mailbox use cases", fill="#f8fafc")
    d.region(1030, 145, 510, 655, "Admin / SOC use cases", fill="#f8fafc")

    d.node(
        "customer",
        20,
        250,
        190,
        260,
        "Customer (user)",
        [],
        tone="navy",
        kind="actor",
        title_size=18,
    )
    d.node(
        "owner",
        1590,
        320,
        190,
        260,
        "Owner / SOC admin",
        [],
        tone="violet",
        kind="actor",
        title_size=17,
    )
    d.node(
        "google",
        825,
        260,
        190,
        230,
        "Google OAuth/Gmail",
        [],
        tone="green",
        kind="actor",
        title_size=14,
    )
    d.node(
        "optional",
        20,
        820,
        190,
        260,
        "Optional AI / DNS",
        [],
        tone="amber",
        kind="actor",
        title_size=16,
    )

    consumer = [
        ("uc1", "Sign in with Google", "ADMIN_EMAIL account gets admin role"),
        ("uc2", "Sync Gmail / upload .eml", "full/incremental, Pub/Sub, simulator"),
        (
            "uc3",
            "Read inbox + Forensic Diagnosis",
            "unread counts, filters, plain-text reader",
        ),
        ("uc4", "Quarantine / Spam / Verify / Move", "diff-only Gmail labels + audit"),
        (
            "uc5",
            "Compose / Reply (explicit confirm)",
            "editable To/Re, attachments, Sent copy",
        ),
        (
            "uc6",
            "Trusted senders (Special Queue)",
            "email/domain allowlist, pre-inference bypass",
        ),
        (
            "uc7",
            "Pull-to-refresh + filters",
            "touch/trackpad pull, unread/read/risk filters",
        ),
        (
            "uc8",
            "Settings + local read state",
            "themes, mark-read-on-open in localStorage",
        ),
        (
            "uc9",
            "Explain report (Groq click only)",
            "redacted evidence, saved once, cached",
        ),
    ]
    for i, (nid, title, sub) in enumerate(consumer):
        d.node(
            nid,
            255,
            200 + i * 98,
            520,
            86,
            title,
            [sub],
            tone="navy",
            kind="oval",
            title_size=18,
            body_size=13,
        )

    admin = [
        (
            "uc10",
            "SOC dashboard (admin only)",
            "global metrics + threat queue overrides",
        ),
        (
            "uc11",
            "Account / sync / watch health",
            "connected + token-stored flags, never secrets",
        ),
        (
            "uc12",
            "Allowlist oversight + audit log",
            "all owners, filters, read-only allowlist",
        ),
        ("uc13", "Admin workspace", "accounts, reference pages, system status"),
        (
            "uc14",
            "OAuth-ready login & simulator",
            "readiness probe; offline mock Google",
        ),
    ]
    for i, (nid, title, sub) in enumerate(admin):
        d.node(
            nid,
            1055,
            205 + i * 108,
            460,
            92,
            title,
            [sub],
            tone="violet" if i < 4 else "teal",
            kind="oval",
            title_size=18,
            body_size=13,
        )

    # Primary consumer associations (all in the left panel, so lines never cross ovals).
    for i in range(9):
        d.edge("customer", f"uc{i + 1}", color="navy", width=2.0, dashed=i >= 3)
    # Admin associations (right panel only).
    for i in range(5):
        d.edge("owner", f"uc{i + 10}", color="violet", width=2.2)
    # Supporting Google actor between the two panels.
    for nid in ("uc1", "uc2", "uc4", "uc5"):
        d.edge("google", nid, color="green", width=2.0)
    # Optional external services support sync/analysis and on-click explanation.
    for nid in ("uc2", "uc9"):
        d.edge("optional", nid, color="amber", width=1.8, dashed=True)
    return d


def use_case_detail() -> Diagram:
    d = Diagram(
        1600,
        865,
        "Use Case Details - sign-in/sync, analysis, consumer actions and SOC",
        "Each column is an end-to-end user goal; arrows show the implemented call/decision path",
        badge="Use cases - details",
    )
    columns = [
        (
            "Auth & Gmail sync",
            "green",
            30,
            [
                (
                    "Start Google OAuth",
                    "PKCE S256 + single-use state; identity + Gmail scopes",
                ),
                (
                    "Callback + token vault",
                    "verified userinfo, role=user, encrypted tokens",
                ),
                ("SPA exchange code", "single-use code -> JWT; never placed in a URL"),
                (
                    "Full / incremental sync",
                    "history cursor, 404/410 fallback, idempotent",
                ),
                (
                    "Watch renewal",
                    "Pub/Sub push verified secret or OIDC; messageId dedupe",
                ),
            ],
        ),
        (
            "Analyze & route",
            "navy",
            415,
            [
                (
                    "Trusted sender check",
                    "per-user email/domain match before analyzers",
                ),
                ("Parse + context", "plain text, links, attachments, auth, sender geo"),
                (
                    "Four analyzers",
                    "text/link/image/document; timeout/failure => INCOMPLETE",
                ),
                (
                    "RiskScorer + report",
                    "weighted product + floors; 4 module rows saved",
                ),
                (
                    "Auto-route + audit",
                    "low -> AI-Verified; phishing -> quarantine; spam -> Spam",
                ),
            ],
        ),
        (
            "Consumer inbox",
            "teal",
            800,
            [
                (
                    "Open content-first reader",
                    "sanitised text; non-clickable links; local read",
                ),
                (
                    "Forensic Diagnosis X-Ray",
                    "collapsed score; expands evidence + modules",
                ),
                ("Explain on click", "redacted evidence -> Groq; saved once, cached"),
                (
                    "Trusted / mailbox actions",
                    "allowlist; quarantine/verify/spam/move with retry",
                ),
                (
                    "Compose / Reply + Sent",
                    "explicit confirm; editable To/Re; Sent copy",
                ),
            ],
        ),
        (
            "Admin / SOC",
            "violet",
            1185,
            [
                (
                    "Admin-only /soc APIs",
                    "JWT role admin required; regular user gets 403/401",
                ),
                ("Global threat queue", "filters level/date/folder/label/owner/search"),
                (
                    "Account + watch health",
                    "sync status/error, watch active, token flag only",
                ),
                (
                    "Allowlist oversight + audit",
                    "read-only all owners; mailbox_action_audit filters",
                ),
                (
                    "Override + drill-down",
                    "quarantine/verify/spam/inbox audited; open in reader",
                ),
            ],
        ),
    ]
    for col_index, (title, color, x, steps) in enumerate(columns):
        d.region(x, 145, 365, 650, title, fill="#f8fafc")
        prev = None
        for i, (step, detail) in enumerate(steps):
            y = 200 + i * 112
            nid = f"detail_{col_index}_{i}"
            d.node(
                nid,
                x + 18,
                y,
                329,
                104,
                step,
                [detail],
                tone=color,
                title_size=17,
                body_size=13,
            )
            if prev:
                d.edge(prev, nid, color=color, width=2.2)
            prev = nid
    return d


def _sequence(
    title: str,
    subtitle: str,
    badge: str,
    lifelines: list[tuple[str, int, int, str, list[str], str]],
    messages: list[tuple[int, int, int, str, str, bool]],
    *,
    width: int = 1600,
    height: int = 1045,
) -> Diagram:
    d = Diagram(width, height, title, subtitle, badge=badge)
    centers: list[float] = []
    for nid, x, w, ltitle, lines, tone in lifelines:
        d.node(
            nid, x, 150, w, 105, ltitle, lines, tone=tone, title_size=17, body_size=12
        )
        cx = x + w / 2
        centers.append(cx)
        d.path(
            [(cx, 255), (cx, height - 75)],
            dashed=True,
            color="slate",
            width=1.8,
            arrow=False,
        )
    for src, dst, y, label, color, dashed in messages:
        d.path(
            [(centers[src], y), (centers[dst], y)],
            label=label,
            color=color,
            dashed=dashed,
            width=2.4,
            label_size=13,
            label_offset=(0, -10),
        )
    return d


def sequence_1() -> Diagram:
    lifelines = [
        ("browser", 25, 225, "Browser SPA", ["React hash routes", "sketch UI"], "navy"),
        ("api", 285, 225, "FastAPI API", ["JWT admin|user", "/api/v1"], "teal"),
        (
            "google",
            545,
            255,
            "Google OAuth / Gmail / PubSub",
            ["OAuth + Gmail API", "optional Pub/Sub"],
            "green",
        ),
        (
            "worker",
            830,
            235,
            "Celery worker + beat",
            ["sync + parse + analyzers", "watch renewal"],
            "amber",
        ),
        (
            "pipeline",
            1095,
            220,
            "Analyzer pipeline",
            ["4 analyzers + scorer", "auto-router"],
            "violet",
        ),
        (
            "storage",
            1345,
            230,
            "MySQL / Redis / audit",
            ["reports + folders", "tokens + audit"],
            "cyan",
        ),
    ]
    messages = [
        (
            0,
            1,
            295,
            "GET /auth/google/start (PKCE S256 + single-use state)",
            "navy",
            False,
        ),
        (1, 2, 355, "authorization-code redirect + state", "green", False),
        (2, 1, 415, "code + verified userinfo -> tokens", "green", False),
        (
            1,
            5,
            475,
            "upsert user(role=user), encrypted tokens, account, watch",
            "cyan",
            False,
        ),
        (1, 0, 535, "302 #/oauth?code=single-use (no JWT in URL)", "navy", True),
        (0, 1, 595, "POST /auth/google/exchange -> JWT", "navy", False),
        (
            0,
            1,
            655,
            "POST sync or Pub/Sub push -> dedupe + enqueue sync",
            "amber",
            False,
        ),
        (1, 2, 715, "messages.list / get(raw) / history.list", "green", False),
        (2, 3, 775, "raw MIME / history events", "green", False),
        (3, 4, 835, "parse -> context -> allowlist? -> 4 analyzers", "violet", False),
        (4, 5, 895, "verdicts + risk score + report + route + audit", "cyan", False),
        (3, 1, 955, "task status / sync_status / last_error", "amber", True),
    ]
    return _sequence(
        "Sequence Diagram (1 of 2) - Google sign-in and Gmail ingestion",
        "OAuth/PKCE + single-use code -> Celery sync -> parser/context -> four analyzers -> persisted report",
        "Sequence 1 of 2",
        lifelines,
        messages,
    )


def sequence_2() -> Diagram:
    lifelines = [
        (
            "browser",
            20,
            220,
            "Browser SPA",
            ["inbox / reader", "compose / SOC"],
            "navy",
        ),
        ("api", 265, 220, "FastAPI API", ["tenant-scoped", "explicit actions"], "teal"),
        ("gmail", 510, 220, "Gmail API", ["labels modify", "send only"], "green"),
        (
            "workers",
            755,
            220,
            "Celery / analyzers",
            ["routing tasks", "report pipeline"],
            "amber",
        ),
        (
            "db",
            1000,
            240,
            "MySQL + audit",
            ["reports, folders", "audit, Sent copies"],
            "cyan",
        ),
        (
            "groq",
            1265,
            300,
            "Groq LLM (optional)",
            ["explain click only", "redacted evidence, cached"],
            "violet",
        ),
    ]
    messages = [
        (
            0,
            1,
            295,
            "open reader: content first, collapsed Forensic Diagnosis",
            "navy",
            False,
        ),
        (
            1,
            4,
            350,
            "load email/report; update local is_read (unread count drops)",
            "cyan",
            False,
        ),
        (0, 1, 405, "expand diagnosis / click Explain", "violet", False),
        (
            1,
            5,
            460,
            "if not cached: structured redacted evidence only",
            "violet",
            False,
        ),
        (
            5,
            1,
            515,
            "explanation text; saved once -> second click cached",
            "violet",
            True,
        ),
        (0, 1, 570, "Quarantine / Spam / Verify / Move / Allow sender", "green", False),
        (1, 2, 625, "diff-only messages.modify (approved labels only)", "green", False),
        (
            1,
            4,
            680,
            "commit local folder/allowlist + audit; failure 503 no change",
            "cyan",
            False,
        ),
        (
            0,
            1,
            735,
            "Compose / Reply with explicit confirmation checkbox",
            "green",
            True,
        ),
        (
            1,
            2,
            790,
            "Gmail send (thread headers) -> save read Sent copy + audit",
            "green",
            False,
        ),
        (
            0,
            1,
            845,
            "feedback (spam/quarantine mail) | admin SOC global views",
            "amber",
            True,
        ),
    ]
    return _sequence(
        "Sequence Diagram (2 of 2) - reader, explicit actions and admin SOC",
        "All mailbox changes are explicit user actions, audited; explain runs only on click and is cached",
        "Sequence 2 of 2",
        lifelines,
        messages,
        height=920,
    )


def class_1() -> Diagram:
    d = Diagram(
        1600,
        1220,
        "Class Diagram (1 of 2) - ingest, parsing, analyzers and verdict contract",
        "Implemented classes in backend/app; a new check is a new Analyzer subclass registered once",
        badge="Class diagram 1 of 2",
    )
    d.node(
        "analyzer",
        500,
        145,
        600,
        140,
        "Analyzer (abstract)",
        [
            "+module: ModuleName",
            "+analyze(email: EmailContext) -> Verdict",
            "+run(ctx): timeout -> failed verdict / INCOMPLETE",
        ],
        tone="dark",
        title_size=22,
        body_size=15,
    )
    analyzers = [
        (
            "text",
            45,
            "TextAnalyzer",
            [
                "TF-IDF baseline / optional Laya",
                "header auth + geo evidence",
                "rules + transactional/password caps",
            ],
        ),
        (
            "link",
            435,
            "LinkAnalyzer",
            [
                "SSRF-safe fast checks",
                "render + brand visual match",
                "optional bounded Groq agent",
            ],
        ),
        (
            "image",
            825,
            "ImageAnalyzer",
            [
                "magic / extension checks",
                "appended/embedded payload",
                "metadata / SVG / bomb guard",
            ],
        ),
        (
            "document",
            1215,
            "DocumentAnalyzer",
            ["PDF/Office/YARA/EICAR", "hash-only VirusTotal", "no-network sandbox"],
        ),
    ]
    for i, (nid, x, title, lines) in enumerate(analyzers):
        d.node(
            nid,
            x,
            350,
            350,
            180,
            title,
            lines,
            tone="navy"
            if nid in {"text", "link"}
            else ("violet" if nid == "image" else "red"),
            title_size=21,
            body_size=14,
        )
        d.edge(
            nid,
            "analyzer",
            "extends" if nid == "link" else "",
            color="slate",
            dashed=True,
            src_anchor="t",
            dst_anchor="b",
            width=2.2,
        )
    row2 = [
        (
            "parser",
            45,
            "EmailParser",
            [
                "+parse(raw: bytes) -> ParsedEmail",
                "multipart / nested / charset",
                "fixture suite + zip-bomb guard",
            ],
        ),
        (
            "context",
            465,
            "EmailContext",
            [
                "subject + plain_text_body",
                "links: EmailLink[]",
                "attachments: EmailAttachment[]",
            ],
        ),
        (
            "verdict",
            865,
            "Verdict + EvidenceItem",
            [
                "module, status, label, score",
                "evidence: code/severity/weight/detail",
                "model_version, duration_ms",
            ],
        ),
        (
            "scorer",
            1245,
            "RiskScorer",
            [
                "+score(verdicts) -> ScoreResult",
                "weighted product + floors",
                "failed => is_incomplete=true",
            ],
        ),
    ]
    for nid, x, title, lines in row2:
        d.node(
            nid,
            x,
            640,
            330,
            170,
            title,
            lines,
            tone="slate",
            title_size=20,
            body_size=14,
        )
    d.edge("parser", "context", "yields", color="slate", width=2.2)
    d.edge("verdict", "scorer", color="slate", width=2.2)
    d.path(
        [(220, 530), (220, 590), (630, 590), (630, 640)],
        "reads context",
        color="slate",
        dashed=True,
        width=2.2,
    )
    d.edge("document", "scorer", "verdict", color="slate", dashed=True, width=2.2)
    row3 = [
        (
            "sources",
            45,
            "Ingest connectors",
            [
                "Google OAuth + GmailApiClient",
                ".eml upload account (owner-scoped)",
                "read-only IMAP / EML folder",
            ],
        ),
        (
            "vault",
            435,
            "OAuthState + vault",
            [
                "PKCE verifier encrypted",
                "single-use state hash",
                "Fernet token encrypt/decrypt",
            ],
        ),
        (
            "sync",
            825,
            "GmailSyncService",
            [
                "full + incremental history",
                "404/410 fallback, idempotent",
                "watch create/renew + audit",
            ],
        ),
        (
            "intel",
            1215,
            "Intel clients",
            [
                "VirusTotal hash-only + limiter",
                "GeoLite2 / DNS / RDAP / TLS",
                "SandboxAnalyzer protocol",
            ],
        ),
    ]
    for nid, x, title, lines in row3:
        d.node(
            nid,
            x,
            905,
            350,
            225,
            title,
            lines,
            tone="teal",
            title_size=19,
            body_size=13,
        )
    d.edge(
        "sources",
        "parser",
        "raw bytes",
        color="teal",
        src_anchor="t",
        dst_anchor="b",
        width=2.2,
    )
    return d


def class_2() -> Diagram:
    d = Diagram(
        1600,
        882,
        "Class Diagram (2 of 2) - scoring, reporting, services and storage",
        "Services behind the API: strict tenant scoping, explicit action safety and truthful failure reporting",
        badge="Class diagram 2 of 2",
    )
    row1 = [
        (
            "risk",
            35,
            "RiskScorer",
            [
                "weighted product",
                "overrides VT/brand/high-confidence",
                "INCOMPLETE on failed module",
            ],
        ),
        (
            "report",
            350,
            "ThreatReport / AnalysisResult",
            [
                "1 email -> 1 report",
                "4 module rows + evidence",
                "optional cached Explanation",
            ],
        ),
        (
            "explain",
            665,
            "ExplanationService",
            [
                "saved row first (no LLM call)",
                "redacts emails/tokens/query",
                "Groq click only + template fallback",
            ],
        ),
        (
            "feedback",
            980,
            "FeedbackService",
            [
                "correct / false_positive / false_negative",
                "comment <=2000 chars",
                "admin CSV/JSON export",
            ],
        ),
        (
            "soc",
            1295,
            "SocService",
            [
                "global overview metrics",
                "threat queue filters",
                "health without secrets + audit",
            ],
        ),
    ]
    for nid, x, title, lines in row1:
        d.node(
            nid,
            x,
            150,
            275,
            205,
            title,
            lines,
            tone="navy" if nid != "soc" else "violet",
            title_size=18,
            body_size=13,
        )
    row2 = [
        (
            "sync",
            35,
            "GmailSyncService",
            [
                "full/incremental + 404/410 fallback",
                "idempotent ingest + watch",
                "errors stored safely",
            ],
        ),
        (
            "route",
            350,
            "Label / RoutingService",
            [
                "diff-only messages.modify",
                "folder + label + audit",
                "failure -> 503, no DB change",
            ],
        ),
        (
            "send",
            665,
            "GmailSendService",
            [
                "confirmed=true required",
                "compose/reply threading + limits",
                "Sent copy + audit; never auto",
            ],
        ),
        (
            "allow",
            980,
            "AllowlistService",
            [
                "normalize email/domain",
                "exact/subdomain, anti-lookalike",
                "pre-inference bypass + audit",
            ],
        ),
        (
            "oauth",
            1295,
            "GoogleOAuthService",
            [
                "PKCE/state + exchange code",
                "encrypted token vault",
                "scopes check + revoke disconnect",
            ],
        ),
    ]
    for nid, x, title, lines in row2:
        d.node(
            nid,
            x,
            405,
            275,
            210,
            title,
            lines,
            tone="teal",
            title_size=18,
            body_size=13,
        )
    row3 = [
        (
            "api",
            35,
            "FastAPI API (app/api)",
            [
                "require_user / require_admin",
                "cross-user ids return 404",
                "owner-scoped upload account",
            ],
        ),
        (
            "workers",
            350,
            "Celery tasks + beat",
            [
                "sync, analyze, route, watch renew",
                "bounded retry + deadline",
                "never calls send service",
            ],
        ),
        (
            "db",
            665,
            "SQLAlchemy 2.1 + Alembic",
            [
                "MySQL 8.4; migrations 0001-0008",
                "canonical 11 + 5 ecosystem tables",
                "owner derived via mail_account",
            ],
        ),
        (
            "frontend",
            980,
            "React 19 SPA",
            [
                "hash routes + no raw HTML",
                "Forensic Diagnosis X-Ray",
                "local read state + localStorage prefs",
            ],
        ),
        (
            "sim",
            1295,
            "Offline simulator / e2e",
            [
                "mock-google + mock-groq",
                "Playwright consumer + SOC flows",
                "57-fixture mixed evaluation",
            ],
        ),
    ]
    for nid, x, title, lines in row3:
        d.node(
            nid,
            x,
            665,
            275,
            170,
            title,
            lines,
            tone="slate",
            title_size=18,
            body_size=13,
        )
    d.path([(172, 355), (172, 405)], color="slate", dashed=True)
    d.path([(172, 615), (172, 665)], color="slate", dashed=True)
    d.path([(487, 355), (487, 405)], color="slate", dashed=True)
    d.path([(802, 355), (802, 405)], color="slate", dashed=True)
    d.path([(1432, 355), (1432, 405)], color="slate", dashed=True)
    return d


def activity_1() -> Diagram:
    d = Diagram(
        1764,
        1260,
        "Activity Diagram (1 of 2) - mailbox ingest to verdicts and risk score",
        "Swimlane-free activity flow with a trusted-sender shortcut and four parallel analyzer branches",
        badge="Activity 1 of 2",
    )
    d.node(
        "start", 792, 135, 180, 50, "Start", [], tone="dark", kind="oval", title_size=18
    )
    d.node(
        "ingest",
        482,
        205,
        800,
        90,
        "Receive mail: Gmail OAuth sync / Pub/Sub push / .eml upload / read-only IMAP",
        ["idempotent by account + Gmail message id / raw hash; raw MIME stored"],
        tone="green",
        title_size=19,
        body_size=13,
    )
    d.edge("start", "ingest", color="slate")
    d.node(
        "trust",
        582,
        315,
        600,
        112,
        "Trusted sender allowlist match?",
        ["per-user exact email or domain/subdomain; never look-alikes"],
        tone="amber",
        kind="diamond",
        title_size=19,
        body_size=13,
    )
    d.edge("ingest", "trust", color="amber")
    d.node(
        "bypass",
        1285,
        320,
        430,
        100,
        "Skipped trusted verdicts",
        ["complete low-risk report; Special Queue label; no heavy analyzers"],
        tone="green",
        title_size=18,
        body_size=13,
    )
    d.edge("trust", "bypass", "yes", color="green", src_anchor="r", dst_anchor="l")
    d.node(
        "parse",
        482,
        445,
        800,
        85,
        "Parse + extract EmailContext (HTML stripped to plain text)",
        [
            "links, attachments, SPF/DKIM/DMARC, sender IP/geo; parser failure surfaces safely"
        ],
        tone="slate",
        title_size=19,
        body_size=13,
    )
    d.edge("trust", "parse", "no", color="slate")
    d.node(
        "fork",
        482,
        555,
        800,
        68,
        "Fork: four independent analyzers (bounded timeout/retry; failed module = INCOMPLETE)",
        [],
        tone="navy",
        kind="pill",
        title_size=17,
    )
    d.edge("parse", "fork", color="navy")
    branches = [
        (
            "btext",
            40,
            "TextAnalyzer",
            [
                "auth + geo evidence",
                "baseline TF-IDF / Laya",
                "rule signals + caps",
                "returns verdict",
            ],
        ),
        (
            "blink",
            455,
            "LinkAnalyzer",
            [
                "SSRF-safe DNS/RDAP/TLS",
                "sandboxed render + brand",
                "optional Groq agent",
                "returns verdict",
            ],
        ),
        (
            "bimage",
            870,
            "ImageAnalyzer",
            [
                "magic/extension checks",
                "appended/embedded payload",
                "SVG + metadata checks",
                "returns verdict",
            ],
        ),
        (
            "bdoc",
            1285,
            "DocumentAnalyzer",
            [
                "PDF/Office/YARA/EICAR",
                "hash-only VirusTotal",
                "no-network sandbox",
                "returns verdict",
            ],
        ),
    ]
    for nid, x, title, lines in branches:
        d.node(
            nid,
            x,
            660,
            385,
            210,
            title,
            lines,
            tone="violet" if nid == "bimage" else ("red" if nid == "bdoc" else "navy"),
            title_size=20,
            body_size=14,
        )
        d.edge("fork", nid, color="navy", src_anchor="b", dst_anchor="t")
    d.node(
        "join",
        482,
        900,
        800,
        62,
        "Join: wait for all four verdicts (skipped modules count as not applicable)",
        [],
        tone="slate",
        kind="pill",
        title_size=17,
    )
    for nid, *_ in branches:
        d.edge(nid, "join", color="slate", src_anchor="b", dst_anchor="t")
    d.node(
        "score",
        482,
        990,
        800,
        88,
        "RiskScorer: weighted product + high-confidence overrides",
        [
            "failed module -> INCOMPLETE (never safe); score 0..1, level low/medium/high/critical"
        ],
        tone="dark",
        title_size=20,
        body_size=13,
    )
    d.edge("join", "score", color="slate")
    d.node(
        "report",
        482,
        1105,
        800,
        86,
        "Build + persist ThreatReport with four AnalysisResult rows",
        [
            "evidence, model versions, labels, INCOMPLETE flag; optional allowlist bypass report included"
        ],
        tone="amber",
        title_size=19,
        body_size=13,
    )
    d.edge("score", "report", color="amber")
    d.edge(
        "bypass",
        "report",
        "low report",
        color="green",
        src_anchor="b",
        dst_anchor="r",
        via=(1495, 1145),
    )
    return d


def activity_2() -> Diagram:
    d = Diagram(
        1600,
        1397,
        "Activity Diagram (2 of 2) - auto-routing, reader actions, feedback and SOC",
        "From a saved threat report to Gmail folder/label changes, consumer workflow, feedback and admin oversight",
        badge="Activity 2 of 2",
    )
    d.node(
        "start",
        560,
        140,
        480,
        72,
        "Threat report saved + risk level known",
        [],
        tone="dark",
        kind="pill",
        title_size=18,
    )
    d.node(
        "route",
        480,
        240,
        640,
        95,
        "Auto-router decision (best-effort after report finalize)",
        [
            "low | high/critical phishing | high/critical spam-style | medium | trusted bypass"
        ],
        tone="amber",
        kind="diamond",
        title_size=18,
        body_size=13,
    )
    d.edge("start", "route", color="amber")
    dests = [
        (
            "r1",
            35,
            "AI-Verified",
            ["low risk complete", "AI-Verified + INBOX"],
            "green",
        ),
        (
            "r2",
            350,
            "AI-Quarantine",
            ["high/critical phishing", "AI-Quarantine label"],
            "red",
        ),
        (
            "r3",
            665,
            "Spam",
            ["high/critical spam-style", "SPAM + AI-Quarantine"],
            "red",
        ),
        ("r4", 980, "Inbox", ["medium / pending", "no label change"], "slate"),
        (
            "r5",
            1295,
            "Special Queue",
            ["trusted allowlist", "Special-Queue + INBOX"],
            "teal",
        ),
    ]
    for nid, x, title, lines, tone in dests:
        d.node(
            nid, x, 385, 270, 105, title, lines, tone=tone, title_size=18, body_size=13
        )
        d.edge("route", nid, color="slate")
    d.node(
        "modify",
        350,
        535,
        900,
        92,
        "Apply Gmail diff-only messages.modify + update local folder + audit",
        [
            "failure: audit error, return retryable 503, leave local state unchanged; no delete/trash"
        ],
        tone="cyan",
        title_size=19,
        body_size=13,
    )
    for nid, *_ in dests:
        if nid != "r4":
            d.edge(nid, "modify", color="cyan")
    d.node(
        "reader",
        430,
        665,
        740,
        95,
        "Consumer inbox / reader (React SPA)",
        [
            "content first; bright UNREAD vs muted READ; auto-sync + 5s refresh + loader bar"
        ],
        tone="navy",
        title_size=20,
        body_size=13,
    )
    d.edge("modify", "reader", color="navy")
    actions = [
        (
            "a1",
            35,
            "Forensic Diagnosis",
            [
                "collapsed score/category",
                "expand evidence/modules",
                "INCOMPLETE never safe",
            ],
            "violet",
        ),
        (
            "a2",
            350,
            "Explain on click",
            [
                "redacted evidence -> Groq",
                "saved once, cached later",
                "template fallback",
            ],
            "amber",
        ),
        (
            "a3",
            665,
            "Feedback",
            [
                "only spam/quarantine mail",
                "correct/FP/FN + comment",
                "admin export only",
            ],
            "teal",
        ),
        (
            "a4",
            980,
            "Explicit actions",
            [
                "quarantine/verify/spam/move",
                "allowlist sender/domain",
                "reply/compose confirmed",
            ],
            "green",
        ),
        (
            "a5",
            1295,
            "Settings + read state",
            ["mark read on open pref", "themes localStorage", "read/unread local only"],
            "navy",
        ),
    ]
    for nid, x, title, lines, tone in actions:
        d.node(
            nid, x, 810, 270, 165, title, lines, tone=tone, title_size=18, body_size=13
        )
        d.edge("reader", nid, color="slate")
    d.node(
        "send",
        665,
        1025,
        800,
        95,
        "Compose / Reply -> Gmail send -> read Sent copy + audit",
        [
            "explicit confirmation required; editable To and Re: subject; attachments limited; failure 502/503, never fake success"
        ],
        tone="green",
        title_size=19,
        body_size=13,
    )
    d.edge("a4", "send", "explicit confirm", color="green")
    d.node(
        "soc",
        380,
        1165,
        840,
        120,
        "SOC dashboard (admin only) + audit trail",
        [
            "global threat queue + overrides, accounts/sync/watch health without secrets, allowlist oversight, mailbox_action_audit filters",
            "OAuth connect/disconnect, routing, send and allowlist events all recorded",
        ],
        tone="violet",
        title_size=20,
        body_size=13,
    )
    d.edge("send", "soc", "audited actions", color="violet")
    d.edge(
        "a1",
        "soc",
        "global drill-down",
        color="violet",
        dashed=True,
        src_anchor="b",
        dst_anchor="t",
        via=(170, 1135),
    )
    d.edge(
        "a5",
        "soc",
        "admin SOC toggle",
        color="violet",
        dashed=True,
        src_anchor="b",
        dst_anchor="t",
        via=(1430, 1135),
        label_offset=(0, 30),
    )
    return d


def er_conceptual() -> Diagram:
    d = Diagram(
        1740,
        1000,
        "ER Diagram - conceptual model (current ecosystem)",
        "Canonical 11-table model plus Phase 9 user ownership, OAuth, label cache, allowlist and audit additions",
        badge="ER conceptual",
    )
    xs = [30, 445, 860, 1275]
    w = 350
    rows = [150, 420, 690]
    h = 170

    def box(
        nid: str, col: int, row: int, title: str, lines: list[str], tone: str
    ) -> None:
        d.node(
            nid,
            xs[col],
            rows[row],
            w,
            h,
            title,
            lines,
            tone=tone,
            title_size=18,
            body_size=13,
        )

    box(
        "user",
        0,
        0,
        "USER (analyst table)",
        [
            "analyst_id, email, role admin|user",
            "google_sub unique",
            "owner of accounts + allowlist",
        ],
        "navy",
    )
    box(
        "account",
        1,
        0,
        "MAIL_ACCOUNT",
        [
            "provider, address, auth_type",
            "owner_user_id -> USER",
            "encrypted Gmail tokens, scopes, sync/watch",
        ],
        "navy",
    )
    box(
        "email",
        2,
        0,
        "EMAIL",
        [
            "account_id -> MAIL_ACCOUNT",
            "gmail_message_id, folder, labels",
            "is_read/read_at, recipients",
        ],
        "navy",
    )
    box(
        "report",
        3,
        0,
        "THREAT_REPORT",
        [
            "email_id unique, risk_score/level",
            "is_incomplete, explanation",
            "auto-routing folder",
        ],
        "teal",
    )
    box(
        "allow",
        0,
        1,
        "ALLOWED_SENDER",
        [
            "user_id -> USER",
            "kind email|domain, normalized value",
            "unique per user; Special Queue bypass",
        ],
        "violet",
    )
    box(
        "labels",
        1,
        1,
        "OAUTH_STATE + LABEL + PUSH",
        [
            "single-use state hash, PKCE verifier",
            "gmail_label cache, push dedupe",
            "tokens encrypted at rest",
        ],
        "violet",
    )
    box(
        "content",
        2,
        1,
        "SENDER_GEO / LINK / ATTACHMENT",
        ["email_id -> EMAIL", "geo, URL checks, reference page", "hashes, MIME, size"],
        "teal",
    )
    box(
        "results",
        3,
        1,
        "ANALYSIS_RESULT + EVIDENCE",
        [
            "report_id -> THREAT_REPORT",
            "4 module verdicts, JSON evidence",
            "score, status, model_version",
        ],
        "teal",
    )
    box(
        "audit",
        0,
        2,
        "MAILBOX_ACTION_AUDIT",
        [
            "user_id/account_id nullable",
            "action, labels before/after JSON",
            "result ok/error/noop, detail",
        ],
        "violet",
    )
    d.node(
        "notes",
        xs[1],
        rows[2],
        765,
        h,
        "Ownership & privacy invariants",
        [
            "All mailbox, report and allowlist queries scoped to the owning user (via mail_account)",
            "OAuth tokens and PKCE verifiers encrypted at rest; never returned by API/UI/logs",
            "Failed analyzer => INCOMPLETE report, never treated as safe; migrations 0001-0008",
            "MySQL 8.4 utf8mb4; raw MIME stored on the isolated mail_store volume",
        ],
        tone="slate",
        title_size=19,
        body_size=13,
    )
    box(
        "explain",
        3,
        2,
        "EXPLANATION / FEEDBACK / REF",
        [
            "one cached explanation per report",
            "many feedback rows per report",
            "reference_page brand screenshots",
        ],
        "amber",
    )

    d.edge("user", "account", "1:N", color="navy")
    d.edge("account", "email", "1:N", color="navy")
    d.edge("email", "report", "1:1", color="teal")
    d.edge("user", "allow", "1:N", color="violet")
    d.edge("account", "labels", "1:N", color="violet")
    d.edge("email", "content", "1:N", color="teal")
    d.edge("report", "results", "1:N", color="teal")
    d.path(
        [(30, 235), (12, 235), (12, 775), (30, 775)],
        "1:N",
        color="violet",
        label_offset=(45, -125),
    )
    d.path(
        [(1625, 235), (1675, 235), (1675, 775), (1625, 775)],
        "1:0..1 / 1:N",
        color="amber",
    )
    return d


def er_canonical() -> Diagram:
    d = Diagram(
        1800,
        1430,
        "ER Diagram - canonical + Phase 9 tables (migrations 0001-0008)",
        "MySQL 8.4 utf8mb4: canonical 11 tables plus allowed_sender, mailbox_action_audit, gmail_label, gmail_push_event, oauth_state",
        badge="ER canonical + Phase 9",
    )
    xs = [30, 445, 860, 1275]
    w = 360
    rows = [145, 400, 655, 910, 1165]
    h = 195

    def table(
        nid: str, col: int, row: int, title: str, lines: list[str], tone: str
    ) -> None:
        d.node(
            nid,
            xs[col],
            rows[row],
            w,
            h,
            title,
            lines,
            tone=tone,
            title_size=18,
            body_size=12,
        )

    table(
        "t_analyst",
        0,
        0,
        "analyst (user)",
        [
            "PK analyst_id BIGINT",
            "email UNIQUE, password_hash",
            "role ENUM(admin,user)",
            "google_sub VARCHAR(255) UNIQUE",
        ],
        "navy",
    )
    table(
        "t_account",
        1,
        0,
        "mail_account",
        [
            "PK account_id BIGINT",
            "provider, address, auth_type",
            "owner_user_id FK -> analyst",
            "gmail_account_id UNIQUE",
            "encrypted access/refresh tokens",
            "scopes, cursor, sync_status, watch",
        ],
        "navy",
    )
    table(
        "t_email",
        2,
        0,
        "email",
        [
            "PK email_id BIGINT",
            "account_id FK -> mail_account",
            "message_id UNIQUE per account",
            "gmail_message_id/thread_id, folder",
            "gmail_label_ids JSON",
            "is_read/read_at, recipients",
            "parse_error",
        ],
        "navy",
    )
    table(
        "t_report",
        3,
        0,
        "threat_report",
        [
            "PK report_id BIGINT",
            "email_id UNIQUE FK -> email",
            "risk_score DECIMAL, risk_level",
            "is_incomplete BOOL",
            "created_at",
        ],
        "teal",
    )

    table(
        "t_allow",
        0,
        1,
        "allowed_sender",
        [
            "PK allowed_id BIGINT",
            "user_id FK -> analyst CASCADE",
            "kind ENUM(email,domain), value",
            "note, created_at",
            "UNIQUE(user_id, kind, value)",
        ],
        "violet",
    )
    table(
        "t_label",
        1,
        1,
        "gmail_label",
        [
            "PK label_cache_id BIGINT",
            "account_id FK -> mail_account",
            "name, gmail_label_id",
            "kind system|user",
            "UNIQUE(account_id, name)",
        ],
        "violet",
    )
    table(
        "t_geo",
        2,
        1,
        "sender_geo",
        [
            "PK geo_id BIGINT",
            "email_id UNIQUE FK -> email",
            "sender_ip, country, city",
            "latitude, longitude",
        ],
        "teal",
    )
    table(
        "t_result",
        3,
        1,
        "analysis_result",
        [
            "PK result_id BIGINT",
            "report_id FK -> threat_report",
            "module ENUM(text,link,image,document)",
            "status, verdict, score, model_version",
            "evidence JSON, created_at",
        ],
        "teal",
    )

    table(
        "t_audit",
        0,
        2,
        "mailbox_action_audit",
        [
            "PK audit_id BIGINT",
            "user_id/account_id FK SET NULL",
            "action, message_id, result",
            "labels_before/after JSON",
            "detail, created_at",
        ],
        "violet",
    )
    table(
        "t_push",
        1,
        2,
        "gmail_push_event",
        [
            "PK message_id VARCHAR(255)",
            "account_id FK SET NULL",
            "history_id, received_at",
            "Pub/Sub replay dedupe",
        ],
        "violet",
    )
    table(
        "t_link",
        2,
        2,
        "link",
        [
            "PK link_id BIGINT",
            "email_id FK -> email",
            "url, anchor_text, domain, final_url",
            "dns_result JSON, is_domain_mismatch",
            "page_id FK -> reference_page nullable",
        ],
        "teal",
    )
    table(
        "t_expl",
        3,
        2,
        "explanation",
        [
            "PK explanation_id BIGINT",
            "report_id UNIQUE FK -> threat_report",
            "explanation_text, llm_model",
            "created_at",
        ],
        "amber",
    )

    table(
        "t_oauth",
        1,
        3,
        "oauth_state",
        [
            "PK state_hash CHAR(64)",
            "provider, purpose, next_path",
            "user_id FK nullable",
            "code_verifier_encrypted",
            "expires_at, created_at",
        ],
        "pink",
    )
    table(
        "t_attach",
        2,
        3,
        "attachment",
        [
            "PK attachment_id BIGINT",
            "email_id FK -> email",
            "file_name, file_type, size",
            "sha256, file_path, is_inline_image",
        ],
        "teal",
    )
    table(
        "t_feedback",
        3,
        3,
        "feedback",
        [
            "PK feedback_id BIGINT",
            "report_id FK -> threat_report",
            "analyst_id/user FK -> analyst",
            "label, comment, created_at",
        ],
        "amber",
    )

    table(
        "t_ref",
        2,
        4,
        "reference_page",
        [
            "PK page_id BIGINT",
            "brand, login_url",
            "allowed_domains JSON",
            "screenshot_path",
        ],
        "amber",
    )

    d.edge("t_analyst", "t_account", "1:N", color="navy")
    d.edge("t_account", "t_email", "1:N", color="navy")
    d.edge("t_email", "t_report", "1:1", color="teal")
    d.edge("t_analyst", "t_allow", "1:N", color="violet")
    d.edge("t_account", "t_label", "1:N", color="violet")
    d.edge("t_email", "t_geo", "1:1", color="teal")
    d.edge("t_report", "t_result", "1:N", color="teal")
    d.path(
        [(30, 242), (12, 242), (12, 752), (30, 752)],
        "1:N",
        color="violet",
        label_offset=(45, -125),
    )
    d.path(
        [(860, 242), (835, 242), (835, 752), (860, 752)],
        "1:N",
        color="teal",
    )
    d.path(
        [(1220, 242), (1247, 242), (1247, 1007), (1220, 1007)],
        "1:N",
        color="teal",
    )
    d.path(
        [(1635, 242), (1680, 242), (1680, 752), (1635, 752)],
        "1:0..1",
        color="amber",
    )
    d.path(
        [(1635, 242), (1725, 242), (1725, 1007), (1635, 1007)],
        "1:N",
        color="amber",
    )
    return d
