"""Current-architecture flowchart, context/DFD and overview diagrams."""

from __future__ import annotations

from diagram_kit import Diagram


def architecture_overview() -> Diagram:
    d = Diagram(
        1800,
        1110,
        "MailSketch - current Phase 9 architecture",
        "Consumer Gmail-like email security workspace + admin-only SOC control room",
        badge="implemented architecture",
    )
    d.region(
        40,
        140,
        1720,
        160,
        "Client layer - React 19 + Vite 8 + Tailwind 3 + Leaflet (hand-drawn sketch theme)",
        fill="#f8fafc",
    )
    d.node(
        "spa",
        65,
        180,
        1670,
        100,
        "Consumer inbox / reader  |  Google OAuth sign-in  |  Compose & Reply  |  Trusted senders  |  Settings  |  SOC view (admin)",
        [
            "Hash routes: #/inbox #/emails/:id #/allowlist #/settings #/admin #/soc    |    Pull-to-refresh + 5s auto-refresh    |    HTML never rendered; plain-text sanitised content only",
        ],
        tone="navy",
        title_size=21,
        body_size=15,
    )
    d.region(
        40,
        330,
        1230,
        450,
        "Application core - FastAPI + Celery + MySQL + Redis",
        fill="#f0fdfa",
        title_x=1268,
        title_anchor="end",
    )
    d.node(
        "api",
        65,
        400,
        400,
        300,
        "FastAPI API (app/api) - JWT role admin|user",
        [
            "Google OAuth 2.0 + PKCE/S256 + single-use state & SPA exchange code",
            "Gmail connect / status / disconnect / Pub/Sub push webhook",
            "Emails, folders, read state, quarantine/verify/spam/move",
            "Allowlist, compose/reply explicit send, Sent copies",
            "Reports, explain (cached), feedback, admin/SOC APIs",
            "Strict tenant scoping: cross-user ids return 404",
        ],
        tone="navy",
        title_size=21,
        body_size=14,
    )
    d.node(
        "worker",
        520,
        400,
        330,
        300,
        "Celery worker + beat",
        [
            "Gmail full / incremental history sync",
            "Watch renewal beat task",
            "Parse -> context -> allowlist",
            "Four analyzers -> score",
            "Persist report + audit",
            "Best-effort auto-routing",
        ],
        tone="teal",
        title_size=20,
        body_size=14,
    )
    d.node(
        "redis",
        920,
        400,
        300,
        125,
        "Redis 7",
        ["Celery broker + result/cache", "Rate limits and short TTL locks"],
        tone="amber",
        title_size=19,
        body_size=13,
    )
    d.node(
        "mysql",
        920,
        560,
        300,
        140,
        "MySQL 8.4 + mail_store volume",
        [
            "Alembic 0001-0008: canonical 11 tables",
            "+ allowed_sender, audit, labels, oauth_state",
            "Raw MIME on mail_store volume",
        ],
        tone="cyan",
        title_size=17,
        body_size=12,
    )
    d.region(1290, 330, 470, 450, "Isolated analysis services", fill="#fefce8")
    d.node(
        "browser_svc",
        1315,
        400,
        420,
        150,
        "Browser renderer (Playwright Chromium)",
        [
            "SSRF guard on every URL/redirect/subrequest",
            "Final URL + screenshot + HTML; sandboxed",
        ],
        tone="violet",
        title_size=18,
        body_size=13,
    )
    d.node(
        "sandbox_svc",
        1315,
        575,
        420,
        150,
        "Document sandbox (no-network container)",
        [
            "Static PDF/Office/YARA/archive handler only",
            "read-only rootfs, caps, tmpfs, no Docker socket",
        ],
        tone="red",
        title_size=18,
        body_size=13,
    )
    d.region(
        40,
        810,
        1720,
        225,
        "External boundaries - optional or user-authorised connections only",
        fill="#f8fafc",
        title_y=1021,
    )
    d.node(
        "google",
        65,
        850,
        430,
        140,
        "Google OAuth + Gmail API + Pub/Sub",
        [
            "Scopes: identity + gmail.modify / labels / send",
            "No delete or trash; no background/auto-send",
            "Mock-google simulator for offline e2e",
        ],
        tone="green",
        title_size=20,
        body_size=13,
    )
    d.node(
        "groq",
        540,
        850,
        380,
        140,
        "Groq LLM (optional key)",
        [
            "Explain only on user click",
            "Redacted structured evidence",
            "Cached; template fallback",
        ],
        tone="amber",
        title_size=20,
        body_size=13,
    )
    d.node(
        "vt_geo",
        970,
        850,
        420,
        140,
        "VirusTotal + GeoLite2 / DNS",
        [
            "VT: attachment SHA-256 hash only",
            "Missing key / unknown hash != clean",
            "GeoIP from local GeoLite2-City",
        ],
        tone="cyan",
        title_size=19,
        body_size=13,
    )
    d.node(
        "sim",
        1440,
        850,
        290,
        140,
        "Offline verification path",
        [
            "mock-google + mock-groq",
            "same interfaces as live",
            "Playwright e2e + 57-fixture mixed evaluation",
        ],
        tone="slate",
        title_size=18,
        body_size=12,
    )
    # Client -> API
    d.path(
        [(265, 280), (265, 400)],
        "HTTPS /api/v1 (JWT)",
        color="navy",
        width=2.6,
    )
    # Core internals
    d.edge("api", "worker", "jobs", color="teal", width=2.6)
    d.edge("worker", "redis", "broker", color="amber", width=2.6)
    d.edge("worker", "mysql", "save", color="cyan", width=2.6)
    d.path(
        [(265, 700), (265, 730), (1070, 730), (1070, 700)],
        "SQLAlchemy 2.1",
        color="cyan",
    )
    # Worker -> isolated services, routed through the corridors between regions
    d.path(
        [(600, 700), (600, 752), (1250, 752), (1250, 475), (1315, 475)],
        "render URL",
        color="violet",
        label_offset=(-260, -12),
    )
    d.path(
        [(730, 700), (730, 774), (1280, 774), (1280, 650), (1315, 650)],
        "document jobs",
        color="red",
    )
    # External boundaries
    d.path([(265, 700), (265, 850)], "OAuth / Gmail / PubSub", color="green")
    d.path(
        [(380, 700), (380, 800), (730, 800), (730, 850)],
        "explain on click",
        color="amber",
    )
    d.path(
        [(820, 700), (820, 790), (1180, 790), (1180, 850)],
        "hash / IP / DNS",
        color="cyan",
        label_offset=(-160, -12),
    )
    return d


def flowchart_full() -> Diagram:
    d = Diagram(
        1700,
        2050,
        "Current system flowchart - end-to-end pipeline",
        "Ingest -> parse/context -> trusted bypass or four analyzers -> score -> report -> route -> inbox/SOC",
        badge="Phase 9 current",
    )
    d.node(
        "src_gmail",
        60,
        160,
        500,
        115,
        "Google OAuth + Gmail API + Pub/Sub",
        ["full/incremental sync; watch renewal; no delete/trash"],
        tone="green",
        body_size=15,
    )
    d.node(
        "src_upload",
        600,
        160,
        480,
        115,
        ".eml upload + read-only IMAP",
        ["Analyse custom mail sidebar dialog; legacy connectors read-only"],
        tone="slate",
        body_size=15,
    )
    d.node(
        "src_mock",
        1140,
        160,
        500,
        115,
        "Offline simulator (mock-google)",
        ["OAuth/Gmail/watch/send contract for tests and demo"],
        tone="cyan",
        body_size=15,
    )
    d.node(
        "api",
        250,
        325,
        540,
        120,
        "FastAPI API + auth",
        [
            "JWT role admin|user; tenant scoping; encrypted token vault; JWT never in URL"
        ],
        tone="navy",
        title_size=21,
        body_size=15,
    )
    d.node(
        "queue",
        900,
        325,
        520,
        120,
        "Redis 7 + Celery worker/beat",
        ["sync, parse, analyze, score, route; periodic sync + watch renewal"],
        tone="teal",
        title_size=21,
        body_size=15,
    )
    d.edge(
        "src_gmail",
        "api",
        "OAuth + push",
        color="green",
        src_anchor="b",
        dst_anchor="t",
    )
    d.edge("src_upload", "api", color="slate", src_anchor="b", dst_anchor="t")
    d.edge(
        "src_mock",
        "queue",
        "API contract",
        color="cyan",
        src_anchor="b",
        dst_anchor="t",
    )
    d.edge("api", "queue", "enqueue", color="teal")
    d.node(
        "parser",
        450,
        505,
        800,
        110,
        "EmailParser -> EmailContext",
        [
            "raw MIME, plain-text body (HTML stripped), links, attachments, auth headers, sender IP + GeoLite2"
        ],
        tone="slate",
        title_size=22,
        body_size=15,
    )
    d.edge("api", "parser", "ingest task", color="navy")
    d.edge("queue", "parser", "worker", color="teal")
    d.node(
        "allowlist",
        540,
        680,
        620,
        130,
        "Trusted sender allowlist match?",
        ["email exact or domain / subdomain; never look-alikes"],
        tone="amber",
        kind="diamond",
        title_size=20,
        body_size=14,
    )
    d.edge("parser", "allowlist", color="amber")
    d.node(
        "bypass",
        1225,
        680,
        420,
        130,
        "Skipped trusted verdicts",
        [
            "no heavy analyzers; complete low-risk report",
            "route -> Special Queue + Gmail label",
        ],
        tone="green",
        title_size=20,
        body_size=14,
    )
    d.edge("allowlist", "bypass", "yes", color="green", src_anchor="r", dst_anchor="l")
    d.node(
        "text",
        50,
        875,
        370,
        170,
        "TextAnalyzer",
        [
            "TF-IDF baseline / optional Laya",
            "header auth, SPF/DKIM/DMARC, sender geo",
            "credential/urgency/financial rules + caps",
        ],
        tone="navy",
        title_size=22,
        body_size=15,
    )
    d.node(
        "link",
        450,
        875,
        370,
        170,
        "LinkAnalyzer",
        [
            "SSRF-safe DNS/RDAP/TLS/redirect",
            "sandboxed render + brand visual match",
            "optional bounded Groq agent",
        ],
        tone="teal",
        title_size=22,
        body_size=15,
    )
    d.node(
        "image",
        850,
        875,
        370,
        170,
        "ImageAnalyzer",
        [
            "magic/extension/signature checks",
            "trailing/embedded payload signatures",
            "metadata, SVG active content, bombs",
        ],
        tone="violet",
        title_size=22,
        body_size=15,
    )
    d.node(
        "document",
        1250,
        875,
        370,
        170,
        "DocumentAnalyzer",
        [
            "PDF/Office/YARA/EICAR static checks",
            "hash-only VirusTotal (optional)",
            "no-network sandbox; never execute on host",
        ],
        tone="red",
        title_size=22,
        body_size=15,
    )
    d.edge(
        "allowlist", "text", "no: fan out", color="navy", src_anchor="b", dst_anchor="t"
    )
    d.path([(445, 960), (640, 960)], color="teal", arrow=True)
    d.path([(845, 960), (1435, 960)], color="violet", arrow=True)
    d.node(
        "score",
        420,
        1110,
        860,
        130,
        "RiskScorer",
        [
            "100 x (1 - PRODUCT(1 - w_i x s_i))  |  failed module -> INCOMPLETE (never safe)",
            "overrides: VT >=3 engines (>=90), brand clone (>=85), high-confidence phishing/malicious attachment (>=65)",
        ],
        tone="dark",
        title_size=23,
        body_size=15,
    )
    for nid in ("text", "link", "image", "document"):
        d.edge(nid, "score", color="slate")
    d.edge(
        "bypass",
        "score",
        "complete report",
        color="green",
        src_anchor="b",
        dst_anchor="r",
    )
    d.node(
        "report",
        430,
        1300,
        840,
        105,
        "ThreatReport + 4 AnalysisResult rows + evidence",
        [
            "saved in MySQL; optional cached Explanation; Feedback; all module status/labels/model versions"
        ],
        tone="slate",
        title_size=22,
        body_size=15,
    )
    d.edge("score", "report", color="slate")
    d.node(
        "router",
        500,
        1455,
        700,
        95,
        "Auto-router + Gmail diff-only modify + audit",
        [
            "low -> AI-Verified | high/critical phishing -> AI-Quarantine | high/critical spam-style -> Spam | medium -> Inbox"
        ],
        tone="amber",
        title_size=20,
        body_size=14,
    )
    d.edge("report", "router", color="amber")
    folders = [
        (
            "f_spam",
            40,
            "Spam",
            "high/critical spam-style\nfinancial lure + urgency",
            "red",
        ),
        (
            "f_quar",
            370,
            "AI-Quarantine",
            "phishing, credential,\nlook-alike links",
            "red",
        ),
        ("f_ver", 700, "AI-Verified", "low risk complete\nreport", "green"),
        ("f_spec", 1030, "Special Queue", "trusted sender\nallowlist match", "teal"),
        ("f_inbox", 1330, "Inbox", "medium / pending\nneeds review", "slate"),
    ]
    for nid, x, title, sub, tone in folders:
        d.node(
            nid,
            x,
            1625,
            300,
            125,
            title,
            sub.split("\n"),
            tone=tone,
            title_size=19,
            body_size=14,
        )
        d.edge("router", nid, color="slate")
    d.node(
        "reader",
        70,
        1810,
        760,
        145,
        "Consumer inbox / reader (React SPA)",
        [
            "bright UNREAD vs muted READ; auto-sync + 5s refresh + loader bar",
            "content first; collapsed Forensic Diagnosis expands to plain-English + technical evidence",
            "Reply/Compose with editable recipient, attachments, explicit confirm; Sent copy; local read state",
        ],
        tone="navy",
        title_size=21,
        body_size=14,
    )
    d.node(
        "soc",
        870,
        1810,
        760,
        145,
        "SOC dashboard (admin only) + audit trail",
        [
            "global metrics, threat queue overrides, account/sync/watch health (no secrets)",
            "allowlist oversight, mailbox_action_audit filters; OAuth connect/disconnect logged",
            "Explain on click only (redacted evidence, cached); feedback only spam/quarantine",
        ],
        tone="violet",
        title_size=21,
        body_size=14,
    )
    d.edge("f_inbox", "reader", "open", color="navy")
    d.edge("f_spam", "reader", "quarantine actions", color="red")
    d.edge("f_quar", "soc", "oversight", color="violet")
    d.edge("router", "soc", "audit", color="slate", dashed=True)
    return d


def dfd_context() -> Diagram:
    d = Diagram(
        1900,
        1030,
        "Data Flow Diagram - Level 0 (context)",
        "MailSketch platform exchanges mail, identity, evidence and actions with four external groups",
        badge="DFD Level 0",
    )
    d.node(
        "platform",
        700,
        400,
        500,
        300,
        "0  MailSketch platform",
        [
            "OAuth 2.0 / PKCE + Gmail sync + Pub/Sub",
            "Four independent analyzers + risk scorer",
            "Auto-routing + audit + consumer inbox",
            "Admin-only SOC dashboard",
            "Optional Groq / VirusTotal checks",
        ],
        tone="dark",
        title_size=25,
        body_size=16,
    )
    d.node(
        "customer",
        50,
        160,
        360,
        180,
        "Customer (role user)",
        [
            "Sign in with Google",
            "Inbox / reader / folders",
            "Compose, reply, allowlist",
        ],
        tone="navy",
        kind="actor",
        title_size=17,
    )
    d.node(
        "owner",
        50,
        760,
        360,
        180,
        "Owner / SOC admin",
        [
            "Global dashboard & queue",
            "Account / watch health",
            "Allowlist oversight + audit",
        ],
        tone="violet",
        kind="actor",
        title_size=17,
    )
    d.node(
        "google",
        1440,
        150,
        400,
        185,
        "Google OAuth / Gmail / Pub/Sub",
        [
            "Authorization code + PKCE",
            "Gmail messages/history/labels",
            "Pub/Sub push notifications",
            "Explicit user send",
        ],
        tone="green",
        title_size=20,
    )
    d.node(
        "groq",
        1470,
        430,
        370,
        140,
        "Groq LLM (optional)",
        [
            "Only on Explain click",
            "Redacted structured evidence",
            "Saved/cached explanation",
        ],
        tone="amber",
        title_size=20,
    )
    d.node(
        "intel",
        1440,
        740,
        400,
        190,
        "GeoLite2 / DNS / VirusTotal",
        [
            "Local GeoLite2-City lookup",
            "DNS / RDAP / TLS / redirect checks",
            "VirusTotal hash-only lookup",
            "Missing key or unknown != clean",
        ],
        tone="cyan",
        title_size=20,
    )
    d.edge("customer", "platform", "sign in, folders, compose/reply", color="navy")
    d.edge("platform", "customer", "inbox, reports, diagnosis", color="navy", offset=28)
    d.edge("owner", "platform", "SOC filters, overrides", color="violet")
    d.edge("platform", "owner", "global metrics, audit", color="violet", offset=28)
    d.edge("google", "platform", "raw mail, history events", color="green")
    d.edge("platform", "google", "labels modify, user send", color="green", offset=28)
    d.edge("platform", "groq", "redacted evidence (click)", color="amber")
    d.edge("groq", "platform", "plain-language explanation", color="amber", offset=26)
    d.edge("platform", "intel", "hashes / IP / domains", color="cyan")
    d.edge("intel", "platform", "reputation / DNS evidence", color="cyan", offset=-30)
    return d


def dfd_level1() -> Diagram:
    d = Diagram(
        1660,
        1068,
        "Data Flow Diagram - Level 1 (processes and stores)",
        "Google OAuth/Gmail sync -> parse -> trust check -> four analyzers -> score -> report/route; user/admin actions",
        badge="DFD Level 1",
    )
    d.region(30, 140, 375, 470, "Ingest & context", fill="#f0fdf4")
    d.node(
        "p1",
        55,
        190,
        325,
        120,
        "1.0 Auth + Gmail sync",
        [
            "OAuth PKCE/state; full/incremental history; watch renew; idempotent raw MIME"
        ],
        tone="green",
        title_size=19,
        body_size=14,
    )
    d.node(
        "p2",
        55,
        330,
        325,
        120,
        "2.0 Parse + extract",
        [
            "EmailParser -> EmailContext; sanitised text; links, attachments, headers, geo"
        ],
        tone="navy",
        title_size=19,
        body_size=14,
    )
    d.node(
        "p3",
        55,
        470,
        325,
        115,
        "3.0 Trusted allowlist?",
        ["email/domain exact/subdomain; bypass emits skipped trusted verdicts"],
        tone="amber",
        title_size=19,
        body_size=14,
    )
    d.region(430, 140, 310, 790, "Four independent analyzers", fill="#eff6ff")
    d.node(
        "p4",
        455,
        190,
        260,
        155,
        "4.0 Text analyzer",
        [
            "TF-IDF baseline / Laya",
            "header auth + sender geo",
            "rules + transactional/password caps",
        ],
        tone="navy",
        title_size=19,
        body_size=14,
    )
    d.node(
        "p5",
        455,
        365,
        260,
        155,
        "5.0 Link analyzer",
        [
            "lexical + SSRF-safe DNS/RDAP/TLS",
            "sandboxed render + brand match",
            "optional bounded Groq agent",
        ],
        tone="teal",
        title_size=19,
        body_size=14,
    )
    d.node(
        "p6",
        455,
        540,
        260,
        155,
        "6.0 Image analyzer",
        [
            "magic/extension/signature",
            "trailing/embedded payloads",
            "metadata, SVG active, bombs",
        ],
        tone="violet",
        title_size=19,
        body_size=14,
    )
    d.node(
        "p7",
        455,
        715,
        260,
        170,
        "7.0 Document analyzer",
        ["PDF/Office/YARA/EICAR", "hash-only VirusTotal", "no-network sandbox"],
        tone="red",
        title_size=19,
        body_size=14,
    )
    d.region(770, 140, 395, 790, "Scoring, reporting, routing", fill="#f5f3ff")
    d.node(
        "p8",
        795,
        190,
        345,
        145,
        "8.0 Risk scorer",
        [
            "100 x (1 - PRODUCT(1 - w_i s_i))",
            "overrides: VT, brand clone, high-confidence",
            "failed module -> INCOMPLETE",
        ],
        tone="dark",
        title_size=20,
        body_size=14,
    )
    d.node(
        "p9",
        795,
        365,
        345,
        145,
        "9.0 ThreatReport + results",
        [
            "one report, 1:N analysis_result rows",
            "evidence, model versions, labels",
            "INCOMPLETE never safe",
        ],
        tone="slate",
        title_size=20,
        body_size=14,
    )
    d.node(
        "p10",
        795,
        540,
        345,
        145,
        "10.0 Auto-route + audit",
        [
            "Spam / AI-Quarantine / AI-Verified",
            "Special Queue / Inbox",
            "Gmail diff-only modify; failure 503",
        ],
        tone="amber",
        title_size=20,
        body_size=14,
    )
    d.node(
        "p11",
        795,
        715,
        345,
        170,
        "11.0 Consumer + SOC UI",
        [
            "reader, forensic diagnosis, explain click",
            "compose/reply explicit send, allowlist",
            "SOC global queue/health/audit (admin)",
        ],
        tone="violet",
        title_size=20,
        body_size=14,
    )
    d.region(1190, 140, 380, 790, "Stores & external systems", fill="#f8fafc")
    d.node(
        "d1",
        1215,
        190,
        330,
        145,
        "D1 Emails + raw MIME",
        [
            "MySQL email + mail_store volume",
            "written by 1.0 sync; gmail id dedupe",
            "folder, labels, is_read/read_at",
        ],
        tone="cyan",
        kind="store",
        title_size=19,
        body_size=14,
    )
    d.node(
        "d2",
        1215,
        365,
        330,
        145,
        "D2 Reports + feedback",
        [
            "threat_report, analysis_result",
            "explanation, feedback, reference_page",
            "per-user owner scope",
        ],
        tone="cyan",
        kind="store",
        title_size=19,
        body_size=14,
    )
    d.node(
        "d3",
        1215,
        540,
        330,
        145,
        "D3 Audit + labels",
        [
            "mailbox_action_audit, gmail_label",
            "oauth_state, allowed_sender",
            "gmail_push_event dedupe",
        ],
        tone="cyan",
        kind="store",
        title_size=19,
        body_size=14,
    )
    d.node(
        "ext",
        1215,
        715,
        330,
        170,
        "Google + optional intel",
        [
            "OAuth/Gmail/PubSub; labels modify",
            "Gmail send; Groq (click only)",
            "VT hash-only; GeoLite2/DNS",
        ],
        tone="green",
        title_size=19,
        body_size=14,
    )
    d.edge("p1", "p2", color="navy")
    d.edge("p2", "p3", color="amber")
    d.edge("p3", "p4", "not trusted", color="navy")
    d.edge("p4", "p8", color="navy", src_anchor="r", dst_anchor="l")
    d.edge("p5", "p8", color="teal", src_anchor="r", dst_anchor="l")
    d.edge("p6", "p8", color="violet", src_anchor="r", dst_anchor="l")
    d.edge("p7", "p8", color="red", src_anchor="r", dst_anchor="l")
    d.edge("p8", "p9", color="slate")
    d.edge("p9", "p10", color="amber")
    d.edge("p10", "p11", color="violet")
    d.edge("p9", "d2", "save", color="cyan", src_anchor="r", dst_anchor="l")
    d.edge("p10", "d3", "audit", color="cyan", src_anchor="r", dst_anchor="l")
    d.edge("p11", "ext", "actions", color="green", src_anchor="r", dst_anchor="l")
    d.path(
        [(1545, 800), (1615, 800), (1615, 128), (330, 128), (330, 190)],
        "sync / push",
        color="green",
        label_offset=(0, -14),
    )
    return d


def dfd_level1_actions() -> Diagram:
    d = Diagram(
        1760,
        750,
        "DFD Level 1 - scoring, reporting and consumer/SOC actions",
        "The output half of the pipeline: score -> save report -> route -> reader/actions -> audit",
        badge="DFD Level 1 (2 of 2)",
    )
    d.node(
        "score",
        30,
        190,
        230,
        280,
        "8.0 Score risk",
        [
            "four verdicts",
            "weighted product",
            "VT / brand / high-confidence floors",
            "failed module = INCOMPLETE",
        ],
        tone="dark",
        title_size=20,
        body_size=13,
    )
    d.node(
        "report",
        290,
        190,
        240,
        280,
        "9.0 Save report",
        [
            "ThreatReport",
            "4 AnalysisResult rows",
            "evidence + model version",
            "optional Explanation",
        ],
        tone="slate",
        title_size=20,
        body_size=13,
    )
    d.node(
        "route",
        560,
        190,
        240,
        280,
        "10.0 Auto-route",
        [
            "low -> AI-Verified",
            "high/critical phishing -> AI-Quarantine",
            "high/critical spam-style -> Spam",
            "medium -> Inbox",
            "Gmail diff-only modify",
        ],
        tone="amber",
        title_size=20,
        body_size=13,
    )
    boxes = [
        ("spam", 850, 145, "Spam", "financial lure + urgency/threat", "red"),
        (
            "quar",
            850,
            240,
            "AI-Quarantine",
            "credential phishing / malicious link",
            "red",
        ),
        ("ver", 850, 335, "AI-Verified", "low-risk complete report", "green"),
        ("spec", 850, 430, "Special Queue", "trusted allowlist match", "teal"),
        ("inbox", 850, 525, "Inbox", "medium / pending review", "slate"),
    ]
    for nid, x, y, title, body, tone in boxes:
        d.node(
            nid, x, y, 265, 78, title, [body], tone=tone, title_size=17, body_size=12
        )
        d.edge("route", nid, color="slate")
    d.node(
        "ui",
        1165,
        175,
        410,
        125,
        "11.0 Consumer inbox / reader",
        [
            "content first; collapsed Forensic Diagnosis",
            "read/unread local; 5s refresh + loader",
            "reports never call Gmail send/delete",
        ],
        tone="navy",
        title_size=19,
        body_size=13,
    )
    d.node(
        "explain",
        1165,
        315,
        410,
        125,
        "12.0 Explain on click + feedback",
        [
            "Groq redacted evidence, cached once",
            "template fallback if key/down",
            "feedback only spam/quarantine mail",
        ],
        tone="amber",
        title_size=19,
        body_size=13,
    )
    d.node(
        "send",
        1165,
        455,
        410,
        145,
        "13.0 Explicit send + audit",
        [
            "compose/reply confirmed=true; Gmail send",
            "Sent folder read copy; To/Re editable",
            "mailbox_action_audit (success/error)",
        ],
        tone="green",
        title_size=19,
        body_size=13,
    )
    # The reader is shown the saved report via the right-hand margin, clear of the folder list.
    d.path(
        [(410, 470), (410, 650), (1620, 650), (1620, 237), (1575, 237)],
        "shown to user",
        color="navy",
        label_offset=(0, -12),
    )
    d.edge("ui", "explain", "user click", color="amber")
    d.path(
        [(1575, 237), (1665, 237), (1665, 527), (1575, 527)],
        "explicit send",
        color="green",
    )
    return d


def dfd_level2() -> Diagram:
    d = Diagram(
        2200,
        2300,
        "Data Flow Diagram - Level 2 (detection, scoring, reporting and actions)",
        "Sub-processes of the four analyzers, risk scorer, report pipeline, consumer actions and SOC oversight",
        badge="DFD Level 2 current",
    )
    # Lane A: text + link
    d.region(
        30,
        145,
        2140,
        660,
        "Detection lane A - Text (4.0) and Link (5.0)",
        fill="#eff6ff",
    )
    for nid, x, title, lines in [
        (
            "t1",
            55,
            "4.1 Header + sender geo",
            ["SPF/DKIM/DMARC", "Received IP chain", "GeoIP unavailable when absent"],
        ),
        (
            "t2",
            430,
            "4.2 Lexical rules",
            [
                "credential/urgency/threat",
                "financial lure",
                "transactional/password caps",
            ],
        ),
        (
            "t3",
            805,
            "4.3 Text model",
            [
                "TF-IDF baseline committed",
                "optional Laya backend",
                "calibrated probability",
            ],
        ),
        (
            "t4",
            1180,
            "4.4 Merge text verdict",
            [
                "evidence codes + weights",
                "label clean/suspicious/malicious",
                "failed -> INCOMPLETE",
            ],
        ),
    ]:
        d.node(
            nid,
            x,
            230,
            320,
            180,
            title,
            lines,
            tone="navy",
            title_size=19,
            body_size=14,
        )
        if nid != "t1":
            pass
    d.edge("t1", "t2", color="navy")
    d.edge("t2", "t3", color="navy")
    d.edge("t3", "t4", color="navy")
    # Link row in same lane lower
    link_items = [
        (
            "l1",
            55,
            "5.1 Extract + validate URLs",
            [
                "HTML anchors, plain URLs",
                "normalize IDN/punycode",
                "anchor vs target mismatch",
            ],
        ),
        (
            "l2",
            390,
            "5.2 SSRF-safe fast checks",
            [
                "public IP only; every redirect",
                "DNS / RDAP / TLS / HTTP",
                "shortener + excessive subdomains",
            ],
        ),
        (
            "l3",
            725,
            "5.3 Sandboxed render",
            [
                "Playwright Chromium service",
                "final URL + screenshot + HTML",
                "no host network access",
            ],
        ),
        (
            "l4",
            1060,
            "5.4 Brand visual + look-alike",
            [
                "reference-page screenshot",
                "perceptual / visual match",
                "wrong domain => floor 85",
            ],
        ),
        (
            "l5",
            1395,
            "5.5 Optional Groq agent",
            [
                "bounded steps + time",
                "prompt-injection resistant",
                "down => deterministic fallback",
            ],
        ),
        (
            "l6",
            1730,
            "5.6 Merge link verdict",
            [
                "evidence + score",
                "brand clone / punycode / IP",
                "skipped when no links",
            ],
        ),
    ]
    for nid, x, title, lines in link_items:
        d.node(
            nid,
            x,
            520,
            300,
            230,
            title,
            lines,
            tone="teal",
            title_size=18,
            body_size=13,
        )
    for a, b in zip(
        ["l1", "l2", "l3", "l4", "l5"], ["l2", "l3", "l4", "l5", "l6"], strict=True
    ):
        d.edge(a, b, color="teal")
    # Lane B: image + document
    d.region(
        30,
        825,
        2140,
        720,
        "Detection lane B - Image (6.0) and Document (7.0)",
        fill="#fef2f2",
    )
    for i, (nid, title, lines) in enumerate(
        [
            (
                "i1",
                "6.1 Signature / extension",
                [
                    "magic bytes vs declared type",
                    "PNG/JPEG/GIF/BMP/WebP/SVG",
                    "extension mismatch = suspicious",
                ],
            ),
            (
                "i2",
                "6.2 Trailing / embedded data",
                [
                    "data after IEND/EOI/;",
                    "embedded ZIP/ELF/PDF sigs",
                    "metadata active payload",
                ],
            ),
            (
                "i3",
                "6.3 Pixel / structure checks",
                [
                    "dimensions + bomb guard",
                    "small-image entropy/LSB",
                    "malformed headers",
                ],
            ),
            (
                "i4",
                "6.4 SVG active content",
                ["script/on*/javascript:", "foreignObject", "flags active SVG"],
            ),
            (
                "i5",
                "6.5 Merge image verdict",
                ["findings + weights", "unreadable => failed", "no images => skipped"],
            ),
        ]
    ):
        x = 55 + i * 420
        d.node(
            nid,
            x,
            900,
            370,
            220,
            title,
            lines,
            tone="violet",
            title_size=18,
            body_size=13,
        )
        if i:
            d.edge(f"i{i}", nid, color="violet")
    doc_items = [
        (
            "d1",
            55,
            "7.1 Static PDF/Office/EICAR",
            [
                "EICAR signature",
                "extension/signature mismatch",
                "executable & archive checks",
            ],
        ),
        (
            "d2",
            390,
            "7.2 PDF deep scan",
            [
                "/JavaScript, /Launch, /AA",
                "embedded files / OpenAction",
                "encrypted PDF = info only",
            ],
        ),
        (
            "d3",
            725,
            "7.3 OOXML/VBA + YARA",
            ["macro project / OLE VBA", "YARA rule scan", "entropy + zip-bomb guard"],
        ),
        (
            "d4",
            1060,
            "7.4 VirusTotal hash-only",
            [
                "SHA-256 lookup only",
                "rate-limited + cached",
                ">=3 engines => floor 90",
                "unknown/missing != clean",
            ],
        ),
        (
            "d5",
            1395,
            "7.5 No-network sandbox",
            [
                "static handler, 5s cap",
                "tmpfs, caps, read-only",
                "never runs host attachment",
            ],
        ),
        (
            "d6",
            1730,
            "7.6 Merge doc verdict",
            ["findings + score", "unreadable => failed", "no documents => skipped"],
        ),
    ]
    for nid, x, title, lines in doc_items:
        d.node(
            nid,
            x,
            1235,
            300,
            245,
            title,
            lines,
            tone="red",
            title_size=18,
            body_size=13,
        )
    for a, b in zip(
        ["d1", "d2", "d3", "d4", "d5"], ["d2", "d3", "d4", "d5", "d6"], strict=True
    ):
        d.edge(a, b, color="red")
    # Lane C: scoring/reporting/actions
    d.region(
        30,
        1570,
        2140,
        690,
        "Scoring, reporting, routing and action lane",
        fill="#f5f3ff",
    )
    row_c1 = [
        (
            "s1",
            55,
            "8.0 RiskScorer",
            [
                "four verdicts + weights",
                "overrides VT/brand/high-confidence",
                "failed => INCOMPLETE",
            ],
        ),
        (
            "s2",
            450,
            "9.0 ThreatReport",
            [
                "one report per email",
                "1:N analysis_result rows",
                "evidence + model version",
            ],
        ),
        (
            "s3",
            845,
            "10.0 Auto-router",
            [
                "low -> AI-Verified",
                "high/critical phishing -> quarantine",
                "high/critical spam-style -> Spam",
                "medium -> Inbox",
            ],
        ),
        (
            "s4",
            1240,
            "11.0 Consumer reader",
            [
                "content first + forensic X-ray",
                "read/unread local state + filters",
                "reply/compose explicit confirm",
            ],
        ),
        (
            "s5",
            1635,
            "12.0 SOC dashboard",
            [
                "admin only: global queue",
                "account/sync/watch health",
                "allowlist + audit oversight",
            ],
        ),
    ]
    for nid, x, title, lines in row_c1:
        d.node(
            nid,
            x,
            1660,
            355,
            200,
            title,
            lines,
            tone="violet" if nid in {"s4", "s5"} else "navy",
            title_size=18,
            body_size=13,
        )
    for a, b in zip(["s1", "s2", "s3", "s4"], ["s2", "s3", "s4", "s5"], strict=True):
        d.edge(a, b, color="violet")
    row_c2 = [
        (
            "a1",
            55,
            "13.0 Explain on click",
            [
                "Groq receives redacted evidence",
                "saved once; second click cached",
                "template fallback",
            ],
        ),
        (
            "a2",
            450,
            "14.0 Feedback capture",
            [
                "spam/quarantine mail only",
                "correct/false positive/negative",
                "CSV/JSON export admin only",
            ],
        ),
        (
            "a3",
            845,
            "15.0 Allowlist CRUD",
            ["per-user email/domain", "409 duplicates; audit", "pre-inference bypass"],
        ),
        (
            "a4",
            1240,
            "16.0 Gmail actions/send",
            [
                "diff-only messages.modify",
                "gmail.send only explicit confirm",
                "failure 502/503 no fake success",
            ],
        ),
        (
            "a5",
            1635,
            "17.0 Audit + Sent copies",
            [
                "mailbox_action_audit every action",
                "local Sent folder read copy",
                "label before/after JSON",
            ],
        ),
    ]
    for nid, x, title, lines in row_c2:
        d.node(
            nid,
            x,
            1920,
            355,
            200,
            title,
            lines,
            tone="amber" if nid in {"a1", "a4"} else "slate",
            title_size=18,
            body_size=13,
        )
    d.edge("s4", "a1", "click", color="amber")
    d.edge("s4", "a2", color="slate")
    d.edge("s4", "a3", color="teal")
    d.edge("s4", "a4", "explicit", color="green")
    d.edge("a4", "a5", color="slate")
    d.edge("s3", "a5", "audit routing", color="slate", dashed=True)
    d.edge("s5", "a5", "reads audit", color="slate", dashed=True)
    return d


def dfd_level2_1() -> Diagram:
    d = Diagram(
        1600,
        1157,
        "DFD Level 2 - detection processes (1 of 3)",
        "Text analyzer (4.0) and Link analyzer (5.0) sub-processes",
        badge="DFD Level 2 (1 of 3)",
    )
    d.region(30, 145, 1540, 430, "4.0 Text analyzer", fill="#eff6ff")
    text_nodes = [
        (
            "t1",
            45,
            "4.1 Header + auth",
            ["SPF / DKIM / DMARC", "Received IP chain", "sender geolocation"],
        ),
        (
            "t2",
            315,
            "4.2 Lexical rules",
            [
                "credential / urgency / threat",
                "financial lure patterns",
                "benign transactional cap",
            ],
        ),
        (
            "t3",
            585,
            "4.3 Text model",
            ["TF-IDF baseline", "optional fine-tuned Laya", "calibrated P(malicious)"],
        ),
        (
            "t4",
            855,
            "4.4 Merge evidence",
            ["rules + model + auth", "password-protected cap", "failed => INCOMPLETE"],
        ),
        (
            "t5",
            1125,
            "4.5 Text verdict",
            [
                "score 0..1 + evidence",
                "label / model version",
                "sender geo data stream",
            ],
        ),
    ]
    prev: str | None = None
    for nid, x, title, lines in text_nodes:
        d.node(
            nid,
            x,
            220,
            245,
            255,
            title,
            lines,
            tone="navy",
            title_size=19,
            body_size=14,
        )
        if prev is not None:
            d.edge(prev, nid, color="navy")
        prev = nid
    d.region(30, 600, 1540, 470, "5.0 Link analyzer", fill="#ecfdf5")
    link_nodes = [
        (
            "l1",
            45,
            "5.1 Extract / normalize",
            [
                "anchors + plain URLs",
                "anchor/target mismatch",
                "punycode / IP / shortener",
            ],
        ),
        (
            "l2",
            315,
            "5.2 Fast checks",
            [
                "public-IP SSRF guard",
                "DNS / RDAP / TLS / redirects",
                "every hop validated",
            ],
        ),
        (
            "l3",
            585,
            "5.3 Render",
            ["sandboxed Chromium", "final URL + screenshot", "HTML parsed safely"],
        ),
        (
            "l4",
            855,
            "5.4 Brand / code checks",
            [
                "reference page visual match",
                "wrong domain => floor 85",
                "optional bounded agent",
            ],
        ),
        (
            "l5",
            1125,
            "5.5 Link verdict",
            ["evidence + score", "no links => skipped", "failed => INCOMPLETE"],
        ),
    ]
    for nid, x, title, lines in link_nodes:
        d.node(
            nid,
            x,
            680,
            245,
            260,
            title,
            lines,
            tone="teal",
            title_size=19,
            body_size=14,
        )
        if nid != "l1":
            d.edge(prev, nid, color="teal")
        prev = nid
    d.edge(
        "t5",
        "l1",
        "each angle independent",
        color="slate",
        dashed=True,
        src_anchor="b",
        dst_anchor="t",
    )
    return d


def dfd_level2_2() -> Diagram:
    d = Diagram(
        1600,
        1054,
        "DFD Level 2 - detection processes (2 of 3)",
        "Image analyzer (6.0) and Document analyzer (7.0) sub-processes",
        badge="DFD Level 2 (2 of 3)",
    )
    d.region(30, 145, 1540, 380, "6.0 Image analyzer", fill="#f5f3ff")
    image_nodes = [
        (
            "i1",
            45,
            "6.1 Signature / extension",
            [
                "magic bytes vs declared",
                "extension mismatch",
                "malformed dimension header",
            ],
        ),
        (
            "i2",
            360,
            "6.2 Trailing / embedded",
            [
                "appended bytes after marker",
                "embedded ZIP/ELF/PDF sigs",
                "metadata active payload",
            ],
        ),
        (
            "i3",
            675,
            "6.3 Metadata / pixels",
            [
                "PNG/JPEG metadata chunks",
                "dimension + bomb guard",
                "weak entropy/LSB signal",
            ],
        ),
        (
            "i4",
            990,
            "6.4 SVG active content",
            [
                "script / event handlers",
                "javascript: / foreignObject",
                "clean SVG allowed",
            ],
        ),
        (
            "i5",
            1305,
            "6.5 Image verdict",
            ["weighted findings", "unreadable => failed", "no images => skipped"],
        ),
    ]
    prev = None
    for i, (nid, x, title, lines) in enumerate(image_nodes):
        d.node(
            nid,
            x,
            210,
            245,
            225,
            title,
            lines,
            tone="violet",
            title_size=18,
            body_size=13,
        )
        if prev is not None:
            d.edge(prev, nid, color="violet")
        prev = nid
    d.region(30, 545, 1540, 480, "7.0 Document analyzer", fill="#fef2f2")
    doc_nodes = [
        (
            "d1",
            45,
            "7.1 Static checks",
            [
                "EICAR signature",
                "extension/signature mismatch",
                "executables + archives",
            ],
        ),
        (
            "d2",
            290,
            "7.2 PDF deep scan",
            [
                "/JavaScript, /AA, /Launch",
                "embedded file / OpenAction",
                "encrypted = info only",
            ],
        ),
        (
            "d3",
            535,
            "7.3 Office / YARA",
            ["OOXML macro project", "OLE VBA", "YARA / entropy"],
        ),
        (
            "d4",
            780,
            "7.4 VirusTotal hash",
            [
                "SHA-256 lookup only",
                "cache + quota limiter",
                ">=3 engines => >=90",
                "unknown != clean",
            ],
        ),
        (
            "d5",
            1025,
            "7.5 Sandbox",
            [
                "no-network container",
                "static-only 5s handler",
                "never executes on host",
            ],
        ),
        (
            "d6",
            1270,
            "7.6 Doc verdict",
            ["findings + score", "failed => INCOMPLETE", "no docs => skipped"],
        ),
    ]
    for i, (nid, x, title, lines) in enumerate(doc_nodes):
        d.node(
            nid, x, 625, 235, 310, title, lines, tone="red", title_size=18, body_size=13
        )
        if i:
            d.edge(prev, nid, color="red")
        prev = nid
    d.edge(
        "i5",
        "d1",
        "independent modules",
        color="slate",
        dashed=True,
        src_anchor="b",
        dst_anchor="t",
    )
    return d


def dfd_level2_3() -> Diagram:
    d = Diagram(
        1600,
        960,
        "DFD Level 2 - scoring, reporting and actions (3 of 3)",
        "RiskScorer -> saved report -> auto-routing -> consumer actions -> explain/feedback/send/audit -> SOC",
        badge="DFD Level 2 (3 of 3)",
    )
    d.node(
        "score",
        45,
        165,
        350,
        180,
        "8.0 RiskScorer",
        [
            "four verdicts + weights",
            "VT / brand clone / high-confidence floors",
            "failed => INCOMPLETE",
        ],
        tone="dark",
        title_size=20,
        body_size=14,
    )
    d.node(
        "report",
        425,
        165,
        350,
        180,
        "9.0 ThreatReport + results",
        [
            "one report per email",
            "1:N analysis_result rows",
            "evidence + model version",
        ],
        tone="slate",
        title_size=20,
        body_size=14,
    )
    d.node(
        "route",
        805,
        165,
        350,
        180,
        "10.0 Auto-router + audit",
        [
            "low / phishing / spam / medium",
            "Gmail diff-only modify",
            "failure audit + retryable 503",
        ],
        tone="amber",
        title_size=20,
        body_size=14,
    )
    d.node(
        "folders",
        1185,
        165,
        370,
        180,
        "Folders + Gmail labels",
        [
            "AI-Verified, AI-Quarantine, Spam",
            "Special-Queue, Inbox, AI-Folder-*",
            "local folder + label cache",
        ],
        tone="teal",
        title_size=20,
        body_size=14,
    )
    d.edge("score", "report", color="slate")
    d.edge("report", "route", color="amber")
    d.edge("route", "folders", color="teal")
    d.node(
        "reader",
        45,
        395,
        350,
        190,
        "11.0 Consumer inbox / reader",
        [
            "content first; collapsed forensic panel",
            "read/unread local + filters",
            "non-clickable sanitised links",
        ],
        tone="navy",
        title_size=20,
        body_size=14,
    )
    d.node(
        "explain",
        425,
        395,
        350,
        190,
        "12.0 Explain / feedback",
        [
            "Groq click only; cached once",
            "redacted evidence; template fallback",
            "feedback only spam/quarantine",
        ],
        tone="amber",
        title_size=20,
        body_size=14,
    )
    d.node(
        "allow",
        805,
        395,
        350,
        190,
        "13.0 Allowlist",
        [
            "trusted email/domain CRUD",
            "pre-inference Special Queue bypass",
            "removal restores analysis",
        ],
        tone="green",
        title_size=20,
        body_size=14,
    )
    d.node(
        "send",
        1185,
        395,
        370,
        190,
        "14.0 Explicit send",
        [
            "compose/reply confirmed=true",
            "Gmail send + Sent copy",
            "no auto-send; audit every try",
        ],
        tone="green",
        title_size=20,
        body_size=14,
    )
    d.path(
        [(1370, 345), (1370, 380), (220, 380), (220, 395)], "mail list", color="navy"
    )
    d.edge("reader", "explain", color="amber")
    d.edge("reader", "allow", color="green")
    d.edge("reader", "send", color="green")
    d.node(
        "audit",
        45,
        635,
        550,
        190,
        "15.0 mailbox_action_audit + gmail_label",
        [
            "every label move / allowlist / OAuth connect-disconnect / send",
            "labels before -> after JSON, result ok/error/noop",
            "replay dedupe for Pub/Sub messageId",
        ],
        tone="cyan",
        title_size=20,
        body_size=14,
    )
    d.node(
        "soc",
        625,
        635,
        550,
        190,
        "16.0 SOC dashboard (admin only)",
        [
            "overview metrics + global threat queue",
            "account / sync / watch health (no secrets)",
            "allowlist oversight + audit filters",
        ],
        tone="violet",
        title_size=20,
        body_size=14,
    )
    d.node(
        "oauth",
        1205,
        635,
        350,
        190,
        "OAuth / token vault",
        [
            "PKCE S256 + single-use state",
            "Fernet-encrypted tokens at rest",
            "JWT only via single-use exchange code",
        ],
        tone="green",
        title_size=20,
        body_size=14,
    )
    for src in ("route", "allow", "send"):
        d.edge(src, "audit", color="cyan", dashed=True)
    d.edge(
        "folders",
        "soc",
        "global view",
        color="violet",
        src_anchor="b",
        dst_anchor="t",
        via=(1450, 615),
        label_offset=(0, 12),
    )
    d.edge("soc", "audit", color="cyan", dashed=True)
    return d
