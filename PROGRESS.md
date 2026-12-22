# Progress
Current phase: 3 (in progress); Phase 2 complete

## Environment (inspected 2026-12-22)
- Windows 11 Home, i7-13620H (10C/16T), 16 GB RAM, NVIDIA RTX 4050 Laptop 6 GB, 121 GB free disk
- Docker 29.4.3 (Docker Desktop, Linux engine, 16 CPUs), Docker Compose v5.1.3
- Node v24.13.0, npm 11.7.0; Python 3.11.7 local (Docker images use Python 3.12)
- User supplied `GROQ_API_KEY` in the local gitignored `.env` on 2026-12-23 (value never printed/logged/committed); VirusTotal, GeoLite2, Gmail OAuth, IMAP remain unset
- `make` installed locally via winget (ezwinports.make 4.4.1) for `make up/test/demo`

## Done
- Repo created (public) with description, 20 topics, 10 issues (#1-#10), 3 milestones, phase/area labels
- Design system written to `design/design.md`; hand-drawn tokens/primitives in `frontend/src/theme` and `frontend/src/components`
- Phase 0: root layout promoted from `context/`, backend FastAPI skeleton with `/health` + `/api/v1/health`, JSON logging with redaction, Celery worker/beat skeleton, browser + sandbox + frontend skeletons, Docker Compose with per-service healthchecks and network isolation, Makefile, GitHub Actions CI (`backend`, `frontend`, `compose`)
- Phase 1.1 (#12, PR #38): SQLAlchemy 2 models for all 11 canonical tables, Alembic initial migration `0001_initial`, constraint/cascade/migration tests
- Phase 1.2 (#13, PR #39): Argon2id password hashing, HS256 JWT login/me, DB-authoritative RBAC dependencies, idempotent admin seed (`python -m app.db.seed`) wired into the api start command after `alembic upgrade head`
- Phase 1.3 (#14, PR #40): Fernet secret encryption (`app/core/crypto.py`), admin-only `/api/v1/accounts` (create/list, secret encrypted at rest, only `has_secret` exposed, sync 501 stub) and `/api/v1/status`
- Phase 2.1 (#15, PR #41): raw MIME storage on `mail_store` (`MAIL_STORE_DIR`, content-addressed paths, atomic writes), idempotent ingest on `(account_id, message_hash)`, `MailConnector.fetch_new_emails()` + `EmlFolderConnector`, `POST /api/v1/emails/upload` (admin + analyst, streaming 25 MB limit, 201/200 duplicate, 413/422 errors)
- Phase 2.2 (#16, PR #42): `EmailParser` (stdlib `email` + `policy.default`) for headers, decoded text/HTML, quoted-printable/base64, bad charsets, nested `message/rfc822`, malformed MIME; limits (25 MB, parts, attachments, MIME depth, body caps) and `ArchiveGuard` zip/gzip bomb bounds (depth 3, ratio 100, entries, per-archive/total uncompressed caps); migration `0002_email_parse_error` adds `email.parse_error`; `parse_email_row` updates status `fetched -> parsed | failed` with recorded reason; upload parses immediately; fixture suite in `backend/tests/fixtures/emails/`
- Phase 2.3 (#17): link extraction (HTML `<a>/<area>` href + anchor text, bare http(s)/www URLs from text and non-anchor visible HTML, IDN→punycode, anchor-domain mismatch flag, normalization + dedupe, 50-link cap with logged truncation) and attachment extraction (magic-byte MIME detection incl. OOXML containers, SHA-256/size, inline-image flag, sanitized display basename, content-addressed storage under `<MAIL_STORE_DIR>/attachments/<sha[:2]>/<sha><ext>` with whitelist extensions); migration `0003_link_domain_mismatch` adds `link.is_domain_mismatch`; `ImapConnector` (stdlib `imaplib`, TLS, readonly `select`, `BODY.PEEK[]`, oversize skip, no password in repr/logs/errors); `GmailConnector` (`gmail.readonly`, refresh token OAuth, only `users.messages.list` / `users.messages.get?format=raw`, 401 single refresh, mocked httpx tests); `build_connector` factory decrypting Fernet secrets in memory; `sync_account` idempotent ingest→parse→extract with `last_sync`; Celery tasks `sync_account`, `parse_email`, beat `sync_all_accounts` (15 min via `SYNC_INTERVAL_MINUTES`), `POST /api/v1/accounts/{id}/sync` returns 202 queued or 503 when queue unavailable; upload runs the same parse+extract pipeline

## Test results
### Phase 0
- Backend: ruff clean, mypy clean (11 files), pytest 14 passed
- Frontend: eslint clean, tsc clean, vitest 3 passed, vite build OK
- Docker Compose: config valid. CI `compose` job builds all images on GitHub runners. Local host full-stack bring-up is still blocked by intermittent PyPI timeouts while building the `api`/`worker` images on this network (see Blocked); local stack `/health` verification will be recorded when the build completes.
- CI: workflow green on Phase 0 PR (#11); required checks + branch protection on `main` verified

### Phase 1 (gate)
Run against MySQL 8.4 compose container (local, host-published through a temporary override on `127.0.0.1:13306`) and in CI `backend` job (MySQL 8.4 + Redis services):
- `ruff check` clean, `ruff format --check` clean, `mypy app` clean (25 files)
- `pytest`: **70 passed** (no skips when `DATABASE_URL` points at MySQL; DB tests skip only when no database is reachable, e.g. plain `pytest` without `DATABASE_URL`)
- Gate items:
  - Migrate up/down on empty MySQL: `test_migrations.py` runs `upgrade head` → `downgrade base` → `upgrade head`, compares all 11 tables' columns against `db/schema.sql`, checks unique keys/FKs/cascade rules (passed in CI and locally)
  - Constraint tests: `test_db_models.py` (duplicate message hash per account, duplicate report per email, FK violations, one-to-one uniques, invalid enums, cascades, restrict deletes, JSON/Decimal/defaults) (passed)
  - Role access tests: `test_auth.py`, `test_accounts.py` (401 anonymous, 403 analyst on admin routes, admin 200, forged `role=admin` claim for an analyst rejected using DB role, deleted-user token rejected, missing `JWT_SECRET` → 503) (passed)
  - No decrypted secret or password hash leaves the API: login response has no password/hash; account responses expose only `has_secret`; secrets/hashes absent from captured logs (`test_auth.py`, `test_accounts.py`, `test_crypto.py`, `test_seed.py`) (passed)

### Phase 2.1 (incremental)
- `ruff check`/`format --check`/`mypy app` clean; pytest **95 passed, 1 skipped** locally with MySQL 8.4 (the skip is a symlink test that needs privileges on Windows; it runs on Linux CI)
- Covered: content-addressed raw file write + row creation, duplicate upload/resync returns existing row and single file, `message_id` extraction/fallback/truncation, upload 413 while reading and 422 for bad extension/empty/missing file, auth (401 anonymous, analyst and admin allowed), oversize skip in connector/service, no email body in responses or logs

### Phase 2.2 (incremental)
- `ruff check`/`format --check`/`mypy app` clean (35 files); pytest **120 passed, 1 skipped** locally with MySQL 8.4 (skip = Windows symlink privilege as above); backend coverage 90%
- Parser fixtures pass: multipart/alternative (RFC 2047 subject, quoted-printable + base64, decoded text/HTML), HTML-only (date to UTC, HTML fallback in `body`), nested `message/rfc822` (inner body + attachment), bad charset (latin-1 fallback), malformed MIME, raw garbage bytes, folded Message-ID, inline image `cid`
- Limits verified: oversize (> 25 MB) rejected before parsing; > 200 parts; > 50 attachments; MIME nesting > 20; empty email; zip bomb ratio (5 MB zeros in a ~5 KB zip) and gzip bomb rejected without decompressing; nested archive depth allows 3 levels and rejects 4th; entry count/per-archive/total uncompressed caps; clean zip allowed
- Service/API: parse updates subject/sender/received_at/raw_headers/body/status; zip-bomb upload stored as `failed` with `parse_error` (never reported safe), duplicate re-upload keeps one row; missing raw file marks failed

### Phase 2.3 (incremental) and Phase 2 gate
- `ruff check`/`format --check`/`mypy app` clean (45 files); pytest **155 passed, 1 skipped** locally with MySQL 8.4 (skip = Windows symlink privilege as above); backend coverage 89%
- Link extraction: href+anchor text, plain-text URLs, IDN/punycode normalisation, anchor-vs-domain mismatch rules (subdomains/`www.` compatible, `paypal.com@evil.example` flagged, punycode anchor flagged), dedupe, non-http schemes skipped, 50-link cap with truncation log; DB rows persisted
- Attachments: magic bytes override declared MIME (PNG declared as PDF, PDF declared as text), OOXML docx/xlsx/pptx classification, suspicious binaries → octet-stream, extension whitelist, display basename sanitised; attachment names `../../escape.txt` / `../invoice.pdf` cannot escape the storage dir (stored content-addressed path verified under `mail_store`, no outside file); inline images flagged; zip-bomb / zip-bomb uploads produce `failed` rows with `parse_error` and no attachment/link rows
- IMAP: fake server asserts TLS `SSLContext` (CERT_REQUIRED), `select("INBOX", readonly=True)`, `uid("fetch", uid, "(RFC822.SIZE BODY.PEEK[])")`, no `store`/`expunge`/`copy`/`move`/`delete`, logout in finally, oversize skipped, password absent from repr/logs/errors; resync with same fake server creates no duplicate rows
- Gmail: mocked `httpx.MockTransport` asserts token refresh POST + only GET `users/me/messages` / `users/me/messages/{id}?format=raw`, pagination, no modify/labels/trash/send paths, token cached, single refresh on 401, oversize/non-base64 raw skipped, failures carry no secrets; live OAuth remains blocked (see Blocked)
- Sync/tasks: `sync_account` ingests+parses+extracts and is idempotent on second sync; 55-link email stores 50 `link` rows and logs `email_links_truncated`; `last_sync` updated; task `sync_account` returns ok/error summary and logs without secrets; `parse_email` task parses+extracts; beat `sync_all_accounts` queues only `active` accounts, survives enqueue errors, and beat schedule is registered (`sync-mailboxes`, 15 min); factory builds eml/imap/gmail connectors or raises `ConnectorConfigError` without leaking secrets
- Sync API: admin `POST /accounts/{id}/sync` → 202 `{"account_id", "status":"queued"}` and enqueues id; unknown 404; queue failure 503; analyst/anonymous still 401/403
- Phase 2 gate: parser fixture suite green; oversize (25 MB) and zip-bomb rejected safely; resync creates no duplicates (EML folder, IMAP fixture, upload, worker task) — ticked in `TASKS.md`

### Phase 3.1 (incremental)
- `ruff check`/`format --check`/`mypy app` clean (54 files); pytest **177 passed, 1 skipped** locally with MySQL 8.4 (skip = Windows symlink privilege); backend coverage 91%
- Verdict contract (`app/schemas/verdict.py`): `{module: text|link|image|document, status: ok|partial|failed|skipped, label, score 0..1 clamped & finite, evidence: [{code, severity, detail}], model_version, duration_ms}`, extra fields forbidden
- `Analyzer` base + `register_analyzer` decorator + single registry (`app/analyzers/registry.py`) exposing `registered_modules()` in canonical order, `create_analyzer(s)`, duplicate/invalid/missing registration errors; `Analyzer.run()` measures `duration_ms` and converts any exception into a `failed` verdict with `analyzer_error` evidence (never raises, never logs the exception message)
- Four `rules-v0` analyzers (registered on import of `app.analyzers`):
  - `TextAnalyzer`: urgency / credential-request / financial-lure / threat keyword rules over subject + body; phishing fixture scores ≥ 0.75 (malicious), clean mail 0.0 (clean), empty mail skipped
  - `LinkAnalyzer`: offline only (no network I/O); IP hosts, shorteners, punycode, conservative brand look-alikes (`paypa1`, `paypalsecure`, `paypal-secure`, `paypal.evil.example`, `micros0ft`, `g00gle`, `app1e`; legitimate `www.paypal.com`, `appleid.apple.com`, `mail.google.com`, `login.microsoftonline.com`, `pineapple.example`, `notpaypal.example` stay clean), anchor/domain mismatch, suspicious TLDs, nonstandard ports, userinfo obfuscation, insecure http; evidence aggregated per code ("2 item(s) ...")
  - `ImageAnalyzer`: magic bytes vs declared type and vs filename extension, appended data after PNG IEND / JPEG EOI / GIF trailer / BMP declared size, embedded archive/executable signatures, SVG active content, excessive pixel dimensions, malformed header; clean PNG/JPEG/SVG score 0.0; unreadable attachment bytes mark the module `failed` (INCOMPLETE), no image attachments → `skipped`
  - `DocumentAnalyzer`: static only; EICAR test signature, executable and archive signatures, extension/signature mismatches, PDF `/JavaScript` `/JS` `/OpenAction` `/AA` `/Launch` `/EmbeddedFile` `/RichMedia` `/XFA`, OOXML VBA macro project, legacy OLE container note; clean PDF/DOCX score 0.0; unreadable attachment → `failed`; images excluded (handled by image analyzer)
- `EmailContext` snapshot loader (`app/analyzers/context.py`) reads persisted links + attachment bytes (missing files become `data=None`, surfaced as `failed`, not clean)
- Unit tests in `test_analyzers.py` cover suspicious/clean fixtures per analyzer, clamped scores, evidence codes, registry rules, crash-to-failed, and DB-backed context loading

### Phase 3.2 (incremental)
- `ruff check`/`format --check`/`mypy app` clean (59 files); pytest **206 passed, 1 skipped** locally with MySQL 8.4 (skip = Windows symlink privilege); backend coverage 91%
- `RiskScorer` (`app/scoring/risk.py`): `risk = 100 * (1 - PRODUCT(1 - w_i * s_i))` over `ok`/`partial` modules, weights from config (`RISK_WEIGHT_TEXT=0.6`, `LINK=0.9`, `IMAGE=0.5`, `DOCUMENT=0.95`), weights and scores clamped to 0..1, result quantised to 0.01 and capped 0..100; levels 0–29.99 low, 30–59.99 medium, 60–79.99 high, 80–100 critical
- Overrides raise (never lower) the score to a floor: VirusTotal `>= 3` engines (explicit `RiskOverrides` or `virustotal_malicious` evidence with `engines=N`, or high/critical severity fallback) → `>= 90`; brand look-alike on a wrong domain (`link_brand_lookalike` / `brand_clone_wrong_domain` evidence or explicit) → `>= 85`; thresholds/floors configurable (`RISK_VT_MIN_ENGINES`, `RISK_VT_FLOOR`, `RISK_BRAND_CLONE_FLOOR`)
- Any `failed` or missing module sets `is_incomplete = true`; `skipped` modules are excluded from the product but do not make the report incomplete; `partial` modules count normally
- Persistence (`app/reports/service.py`): one `threat_report` per email (update in place, unique by email) + four `analysis_result` rows (`module`, `status`, `verdict` label, score 0..1 as `Numeric(4,4)`, JSON evidence, `model_version`), re-running replaces results idempotently; deterministic summary names score/level/modules and adds `INCOMPLETE ... not safe` when incomplete
- Pipeline (`app/reports/pipeline.py`): `prepare` parses if still `fetched` (zip-bomb/unparseable email → all four modules `failed` with `email_parse_failed`, report persisted, email `failed`, never safe) and sets email `analyzing`; a crashing analyzer becomes a `failed`/`incomplete` verdict with `analyzer_error` evidence while the other three still complete; unreadable attachment bytes mark the owning module `failed`; final status `done` or `failed` (parse failure)
- Celery canvas (`app/workers/tasks.py`): `parse_email` now enqueues `analyze_email` after a successful parse; `analyze_email` prepares the email then publishes a `chord(group(analyze_module × 4), finalize_report)`; `analyze_module` has `soft_time_limit=ANALYZER_TIMEOUT_SECONDS` (30s), hard limit +5s, `max_retries=ANALYZER_MAX_RETRIES` (2) with capped countdown, timeout/crash/exhausted retries become `failed` payloads (`analyzer_timeout` / `analyzer_error`) instead of losing the report; `finalize_report` validates payloads (missing/invalid/mismatched module → `failed` with `missing_module_result` / `invalid_module_result`), scores and persists; broker publish failure returns `error` and reverts `analyzing` to `parsed`/`failed`; finalize crash marks email `failed`
- Tests: `test_scoring.py` (formula, weights/clamping, level boundaries incl. rounding edge, failed/skipped/partial/missing, VT and brand-clone overrides from explicit + evidence, configurable thresholds/floors) and `test_analysis_pipeline.py` (end-to-end phishing email report + idempotent rerun, crashing analyzer → INCOMPLETE report that exists, invalid/missing payloads, zip-bomb parse failure → INCOMPLETE report, missing attachment → INCOMPLETE, Celery canvas shape + timeouts + retries + publish/finalize failures)

## Blocked / needs user
- API keys for live checks (not needed for mocked tests / offline demo):
  - `VIRUSTOTAL_API_KEY` (hash lookup; live phase 6)
  - GeoLite2-City.mmdb + MaxMind licence key (geolocation; phase 4)
  - `GMAIL_CLIENT_ID` / `GMAIL_CLIENT_SECRET` (and a test mailbox OAuth consent) and an IMAP account/app password (live mailbox; both connectors are tested against fixtures/mocks)
  - Note: `GROQ_API_KEY` was added by the user to the local gitignored `.env`; live Groq tests will be exercised once the agent/explain modules are implemented (phases 5/7).
- Local Docker image builds for `api`/`worker` intermittently stall on PyPI downloads on this network; GitHub Actions `compose`/`backend` jobs are authoritative for image builds and tests.
- Host port 3306 is occupied by the user's own MySQL; compose publishes no host ports for `mysql`/`redis` (internal-only networks). Local host-side DB tests use a temporary compose override mapping `127.0.0.1:13306` / `127.0.0.1:16379` (not committed).
