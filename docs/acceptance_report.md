# Acceptance report (A1-A17)

Living evidence log for `docs/10_acceptance_criteria.md`. Final audit entries completed in P8.3 on
2026-12-24 with exact commands, observed output and commit/branch context.

Verification run context: branch `p8-3/final-audit` (base `af76a2f` + final audit changes, CI
authoritative on the PR). Local commands used isolated dummy secrets and a temporary MySQL 8.4 +
Redis 7 pair (`127.0.0.1:13306` / `127.0.0.1:16379`) with live keys cleared/forced offline; `.env`
secrets were never printed or committed.

## A1 - Clean clone + `.env` + `docker compose up --build`: all services healthy

Status: **PASS**.

Evidence:
- Local full stack on Windows Docker Desktop: `docker compose ps` reports `api`, `worker`, `beat`,
  `browser`, `sandbox`, `frontend`, `mysql`, `redis` all `running (healthy)`; `/health` and
  `http://127.0.0.1:3000/api/v1/health` respond 200.
- CI `compose` job validates `docker compose config -q`, builds all images and runs
  `scripts/verify_sandbox_isolation.py`.
- Step-by-step `.env` / Docker / non-Docker instructions are in `README.md`; required secrets are
  generated locally (`JWT_SECRET`, `FERNET_KEY`, `ADMIN_*`), `.env` is gitignored.

## A2 - Admin login, add account, system status; non-admin blocked from admin APIs

Status: **PASS**.

Evidence:
- `backend/tests/test_auth.py`, `test_accounts.py`, `test_reference_pages.py`, `test_security.py`,
  `test_health.py`: Argon2id login, admin-only account/reference/status endpoints, non-admin 403,
  anonymous 401, forged/expired/deleted-user tokens rejected.
- Phase 9 role migration covered in `test_migrations.py` / `test_tenant_isolation.py`
  (`analyst`→`user`, `admin` owner/SOC only; cross-tenant 404, SOC APIs 403 for users).
- Admin workspace UI uses OAuth connect for Gmail (no raw Gmail token/password fields);
  `POST /accounts` rejects `provider=gmail` with 400.

## A3 - `.eml` upload, IMAP sync, Gmail OAuth, no duplicates, mail stays unread

Status: **PASS (offline/simulator verified) - live Google pending owner GCP credentials**.

Evidence:
- `.eml` upload: `test_emails_upload.py`, `test_attachments_extraction.py`, Playwright sidebar
  "Analyse custom mail" flow; upload names never escape the mail store; per-user upload account.
- IMAP: `test_imap_connector.py` asserts `BODY.PEEK` so fetched mail stays unread; read-only
  legacy connector, secrets encrypted at rest.
- Gmail OAuth/sync: `test_google_oauth.py` (PKCE S256, single-use state/exchange code, encrypted
  vault, no secrets in responses), `test_gmail_client.py`, `test_gmail_sync.py` (full/incremental
  history, 404/410 fallback, idempotent no duplicates, watch renewal), `test_gmail_pubsub.py`
  (signature/JWT verification, `messageId` replay dedupe), Playwright mock Google flow.
- Read state is local (`email.is_read`/`read_at`, migration 0007); `POST /emails/{id}/read|unread`
  is owner-scoped; Gmail UNREAD labels are not modified.
- Honest blocker: live Google OAuth/Gmail/PubSub is not exercised without the owner's GCP project
  and credentials in `.env`; the local simulator (`e2e/mock_google.py`,
  `docker-compose.e2e.yml`) covers the complete flow and is documented in
  `docs/12_google_integration.md`.

## A4 - Parser fixture suite (multipart, HTML, nested, bad charset, attachments, malformed)

Status: **PASS**.

Evidence: `backend/tests/test_parser.py`, `test_attachments_extraction.py`,
`test_emails_upload.py`, `test_eml_connector.py`, `test_reports_api.py` + `samples/*.eml`; full suite passed 535/538 with 3
environment-gated skips (no failures). Parser enforces mail/link/archive/zip-bomb limits; parser
rejection stores `email.parse_error` and persists an INCOMPLETE report, never safe.

## A5 - Text F1 >= 0.95 and FPR <= 3% on held-out set; metrics vs baseline documented

Status: **PASS**.

Evidence (`ml/reports/model_card.md`, `baseline_metrics.*`, `laya_metrics.*`):
- TF-IDF baseline (`tfidf-logreg-v1`, default): held-out test F1 **0.9844**, FPR **0.0067**
  (local splits); re-scored on rebuilt splits F1 **0.9932**, FPR **0.0067**.
- Fine-tuned Laya (`laya-email-ft-v1`): test F1 **0.9680**, FPR **0.0200** (meets A5; optional
  backend, checkpoint public on Kaggle Models).
- Laya stock (`laya-0.6.0`): F1 0.9061, FPR 0.0633 - does **not** meet A5, documented honestly.
- Mixed-set end-to-end evaluation (`python -m ml.eval.evaluate_e2e`, 57 synthetic fixtures through
  real offline parser/analyzers/scorer): flagged accuracy/precision/recall/F1 **1.0**, FPR **0.0**
  (TN 24 / FP 0 / FN 0 / TP 33), severity expectations **57/57**, 0 INCOMPLETE; high-risk band
  precision **1.0** / recall **0.6364**.

## A6 - Sender IP/geo shown when present, "unavailable" otherwise

Status: **PASS**.

Evidence: `test_headers_geo.py` IP extraction, SPF/DKIM/DMARC parsing and GeoLite2 lookup;
`test_analyzers.py` / `test_ml_pipeline.py` header and geo evidence; UI shows "sending server location" map with
offline fallback and explicitly says unavailable when Gmail hides the sender IP; model card and
limitations note headers can be forged and location is the sending server, not the person.

## A7 - Link recall >= 0.85 and precision >= 0.85 on >= 50 fixtures; brand clone detected

Status: **PASS**.

Evidence: `test_link_fixtures.py` over 64 labelled local URLs: precision **1.0**, recall **1.0**,
F1 **1.0**, FPR **0.0**, brand clones **10/10** detected; `test_link_checks.py` and
`test_ml_pipeline.py` cover lexical/DNS/RDAP/TLS/redirect checks, anchor/domain mismatch, brand look-alikes and visual
match override >= 85. Live network checks/rendering are settings, off by default in tests/demo.

## A8 - Agent within step/time limits, prompt-injection safe, works with Groq down

Status: **PASS**.

Evidence: `backend/tests/test_source_agent.py`: bounded max 6 steps / 30 s per URL, one tool call
at a time, tool/URL allowlist, untrusted delimiters, prompt-injection fixtures cannot alter
instructions or permissions, deterministic fixed tool sequence and template fallback when Groq is
down/429; `test_explanations.py` covers redaction, delimiting,
retry and template fallback.

## A9 - Image fixtures flagged; clean images not

Status: **PASS**.

Evidence: `backend/tests/test_image_checks.py` (appended data, fake extension, embedded archive,
SVG active content, metadata payload flagged; clean PNG/JPEG/GIF not); `test_analyzers.py`; image
extension mismatch weight **0.6** (suspicious indicator, not definitive alone); mixed-set
`malicious_attachment` category 11/11 severity met.

## A10 - EICAR, macro and PDF-JavaScript flagged; sandbox verified no network

Status: **PASS**.

Evidence: `test_document_checks.py`, `test_analyzers.py`, `test_ml_pipeline.py` (EICAR, OOXML macro
project, PDF JavaScript including compressed streams/OpenAction/Launch flagged; clean docs low;
benign initial-view OpenAction and encrypted PDF notices low). Sandbox: static compose/Dockerfile
assertions in `test_sandbox.py` (network none, non-root, read-only rootfs, tmpfs, cap_drop ALL,
no-new-privileges, memory/CPU/pid/time limits, no Docker socket) and runtime container probe
`scripts/verify_sandbox_isolation.py` in CI `compose` job. Offline mixed-set document fixtures
13 ok, 0 failures. Honest note: container shares host kernel, static-only parsing, not a malware
lab (`docs/13_limitations.md`).

## A11 - One report per email with four module results; failures show INCOMPLETE

Status: **PASS**.

Evidence: `test_analysis_pipeline.py` (one `threat_report` + four `analysis_result` rows with
model versions), `test_scoring.py` (failed module → `is_incomplete=true` and not safe; high-confidence
credential-phishing/malicious-attachment floors >=65, VT >=90, brand clone >=85), frontend
`ForensicDiagnosisPanel` tests assert INCOMPLETE is always "NOT fully verified"/never safe.

## A12 - Explain calls Groq only on click; second click uses saved text

Status: **PASS**.

Evidence: `test_explanations.py` (cached `explanation` row returned with no new LLM call; redacted
structured evidence only; timeout/429 template fallback), frontend reader/ReportDetail tests assert
no call on render and saved-copy reuse message; Playwright e2e checks one Groq mock call then
cached second click.

## A13 - Feedback saved and exportable

Status: **PASS**.

Evidence: `test_feedback.py` / `test_reports_api.py`: feedback validation, saved rows, duplicate
handling; CSV/JSON export is admin-only with CSV formula-injection escaping; frontend feedback form
tests (shown only on spam/quarantine mail in consumer reader) and Playwright feedback flow.

## A14 - Security suite (SSRF, auth/RBAC, XSS, secret leak, traversal, zip bomb, prompt injection, headers, sandbox)

Status: **PASS** (automated suite; CI authoritative for MySQL-backed tests and runtime sandbox container).

Evidence:
- SSRF: `backend/tests/test_ssrf.py` (public-IP-only validation on every address/redirect, metadata/private/
  loopback/IPv6-mapped/legacy-IP blocks), `test_browser_service.py` (every browser navigation/subrequest
  validated, test-mode loopback allowlist only), `test_link_checks.py` blocked fetches.
- Auth/RBAC: `backend/tests/test_auth.py`, `test_accounts.py`, `test_reference_pages.py`,
  `test_security.py` (Argon2id, forged/deleted-user/expired token, admin-only routes, logout/revocation).
- XSS: `backend/tests/test_reports_api.py` HTML sanitisation + `samples/xss.eml` API sanitisation test in
  `test_security_hardening.py`; frontend `ReportDetailPage.xss.test.tsx` (no script/img/iframe/anchor/event
  handlers, no `dangerouslySetInnerHTML`/`.innerHTML =` in source); Playwright e2e uploads `samples/xss.eml`
  and asserts inert rendering with zero dialogs.
- Secret leak: `test_logging.py` (redaction of keys/tokens/bearer/gsk patterns), `test_accounts.py` (secrets
  encrypted at rest, only `has_secret` exposed, logs capture secret absence), `test_security_hardening.py`
  (configured secret sentinel values never appear in `/`, `/health`, `/api/v1/health`, `/api/openapi.json`;
  unhandled exception handler returns generic `{"detail": "Internal server error"}` and logs only the error
  type/path).
- Upload traversal: `test_attachments_extraction.py`, `test_emails_upload.py` (attachment `../../` names
  cannot escape mail store) and `test_security_hardening.py` (upload filename `../../escape/xss.eml` stays
  content-addressed inside `MAIL_STORE_DIR`; storage helpers reject invalid/traversal inputs).
- Zip bomb / parser limits: `test_parser.py`, `test_emails_upload.py`, `test_analysis_pipeline.py` (ratio,
  entries, depth, size limits -> failed row + INCOMPLETE report, never safe).
- Prompt injection: `test_source_agent.py` (untrusted delimiters, tool/URL allowlist, bounded steps/time,
  Groq-down deterministic fallback), `test_explanations.py` (untrusted evidence framing, closing-tag
  neutralization, redaction, 429/5xx retry + template fallback).
- Insecure headers: `backend/app/main.py` middleware sets `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, strict CSP and
  `Cache-Control: no-store` on API/health responses; `frontend/nginx.conf` repeats headers on `/assets/`
  and adds a self-only CSP allowing only OSM tile images; tested by `test_security_hardening.py`.
- Sandbox isolation: static compose/Dockerfile assertions + worker no-network code scan in
  `test_sandbox.py`; runtime container job probe `scripts/verify_sandbox_isolation.py` runs in CI `compose`
  job (test job processes PDF through shared volume, then verifies socket connection fails inside container).
- Phase 9 policy/tenant invariants: no delete/trash paths, confirmed-send-only source scan, encrypted
  token vault, cross-tenant 404, admin-only SOC, OAuth state/PKCE replay tests; full local suite
  535 passed / 3 skipped on 2026-12-24.

## A15 - Typical email reported in <= 30 s on CPU (no live rendering)

Status: **PASS** (offline benchmark; cold run includes baseline model load).

Evidence:
- `scripts/benchmark_email.py` runs parse -> extraction/context -> four analyzers -> risk score in-process
  with `GROQ_API_KEY=""`, `VIRUSTOTAL_API_KEY=""`, `LIVE_LINK_RENDERING=false`,
  `LINK_FAST_CHECKS_LIVE=false`, `TEXT_MODEL_BACKEND=baseline`, `SANDBOX_ENABLED=false`.
- Recorded machine: Windows 11 Home, i7-13620H (10C/16T), 16 GB RAM, CPU-only Python 3.12 venv.
- Recorded results (`ml/reports/performance.json`, limit 30,000 ms):

| Sample | Total ms | Parse ms | Text ms | Link ms | Risk | Within 30 s |
|---|---:|---:|---:|---:|---|---|
| clean.eml | 1736.9 | 33.3 | 1703.5 | 0.0 | low | PASS |
| spam.eml | 8.2 | 1.3 | 6.8 | 0.0 | medium | PASS |
| phishing-text.eml | 11.8 | 1.9 | 7.4 | 0.2 | critical | PASS |
| forged-headers.eml | 7.8 | 1.4 | 6.0 | 0.2 | critical | PASS |
| xss.eml | 7.8 | 1.6 | 5.6 | 0.2 | medium | PASS |

- Regression test `backend/tests/test_performance.py` enforces the <=30 s limit offline.
- Mixed-set evaluation latency (57 fixtures, offline, cold model load): mean 50.5 ms, max
  2158.6 ms, total 2881.2 ms, all <= 30 s (`ml/reports/e2e_eval.json`).

## A16 - Backend coverage >= 70%; e2e demo test passes; `make demo` seeds and runs demo

Status: **PASS**.

Evidence:
- Local authoritative run 2026-12-24: `pytest --cov=app --cov-report=term-missing
  --cov-fail-under=70 -q -p no:warnings` → **535 passed, 3 skipped**, total coverage **87.64%**
  (threshold 70% reached). 3 skips are environment-gated (live/docker markers without keys/flag).
- `backend/app/demo.py`: deterministic offline seed (`python -m app.demo`) forces offline env (no
  Groq/VirusTotal/live link rendering/sandbox), seeds admin + demo analyst, demo EML mailbox
  account, one Demo Bank reference page with stored synthetic PNG screenshot, and ingests/analyses
  `samples/{clean,spam,phishing-text,forged-headers,xss}.eml` via the real parse/extract/pipeline
  path; idempotent on rerun; prints `DEMO_OK` JSON summary. Local run on temp MySQL observed:
  `Reports: 5 (all complete: True)` and `DEMO_OK {... "reports_complete": true,
  "total_reports": 5}`.
- `Makefile` `demo` target brings up the compose stack (`up -d --build --wait`) and runs
  `python -m app.demo` in the api container.
- CI backend job runs coverage gate; e2e job runs `python -m app.demo` inside the compose stack
  after Playwright and asserts `DEMO_OK` + complete reports. DB test `backend/tests/test_demo.py`
  covers deterministic seeding, counts, idempotency and report completeness.
- Frontend verification 2026-12-24: `npm run lint`, `npm run typecheck`, `npm run test -- --run`
  (16 files, **82 passed**, including pull-to-refresh wheel/touch/min-spin tests), `npm run build`
  all clean. Playwright e2e runs in CI against fresh mock-Google/mock-Groq compose stack.

## A17 - README, setup guide, model card, limitations and viva demo script written

Status: **PASS**.

Evidence:
- `README.md`: architecture/design diagram gallery with all 15 updated Phase 9 diagrams embedded
  and described (architecture overview, flowcharts, DFD level 0/1/2, use cases, ER conceptual and
  canonical migrations 0001–0008, UML class/sequence/activity), 9 actual Playwright screenshots,
  step-by-step Docker and non-Docker run instructions, migration table through `0008_p9_sent_mail`,
  pull-to-refresh, mixed-set evaluation, VirusTotal live check, security/limitations links.
- `docs/02_architecture.md` and `docs/04_modules.md` rewritten to the implemented Phase 9 system;
  `docs/03_database.md` + `db/schema.sql` current for migrations 0001–0008;
  `docs/12_google_integration.md` GCP/OAuth/Gmail/PubSub/scopes/privacy/limitations/viva script;
  `docs/13_limitations.md` consolidated honest limitations; `ml/reports/model_card.md` with
  calibration and mixed-set results; `docs/viva_demo_script.md` updated with demo/eval/VT evidence.
- All diagram PNG/JPEG outputs, slide assets (`docs/diagrams/slides/`), HTML sources
  (`docs/diagrams/src/`), local root mirrors, both PPT decks and `docs/source/presentation_text.md`
  updated to the current Phase 9 architecture.
- OpenAPI docs remain served at `/docs`; `docs/05_api.md` and `docs/11_testing.md` describe current
  endpoints/flows.

## Phase 9 ecosystem acceptance (A18–A26)

Date: 2026-12-24. Branch `p9-9/simulator-docs` / `p8-3/final-audit` (local verification + CI; live
Google blocked on owner credentials).

- A18 Roles/tenant isolation: `test_migrations.py` role migration analytics→user; `test_mail_state.py`, `test_soc_api.py`, `test_allowlist.py`, `test_gmail_send.py`, `test_gmail_routing.py`, `test_tenant_isolation.py` (404 cross-tenant, 403 SOC for user, 401 anonymous).
- A19 Google OAuth: `test_google_oauth.py` (PKCE/state single-use, exchange code, auto-connect, encrypted vault, no secrets in responses, gmail raw-create 400, status probe, `test_google_login_promotes_configured_admin_email`); login UI is Google-only (no email/password form); admin Google account from `ADMIN_EMAIL` gets role `admin`; live check against real Google credentials: `/auth/google/start` -> 302 to `accounts.google.com` with matching client/redirect/scopes/PKCE, token endpoint returned expected `invalid_grant` for dummy code (valid client credentials), and Playwright reached Google's "Sign in to continue to MailSketch" page with zero password/email inputs on our login page; simulator contract `SIMULATOR_OK`; Playwright Google mock login.
- A20 Gmail sync/PubSub: `test_gmail_client.py`, `test_gmail_sync.py`, `test_gmail_pubsub.py`, `test_sync_tasks.py`; fresh compose e2e auto-sync + history sync + watch active.
- A21 Labels/folders/routing: `test_gmail_routing.py` (label cache/diff modify/failure retryable/no DB change/tenant), new auto-spam vs phishing test; Playwright shows AI-Quarantine/Spam/Verified/Special Queue routing.
- A22 Allowlist: `test_allowlist.py` (normalization/matching CRUD/409/audit/tenant/bypass/removal/Gmail label failure).
- A23 Explicit send: `test_gmail_send.py` (confirmation/scope/rate limit/MIME/threading/attachments/audit/failure/no auto-send scan, editable reply To/subject, Sent copy), frontend ComposeModal tests (confirmation, attachments, suggestions, reply retry/401).
- A24 Consumer inbox/reader: Vitest 82 passed/16 files (read filters/count refresh/loader bar, collapsed forensic then expand, feedback only quarantine/spam, reply editable fields, Sent reader, settings theme/prefs, compose attachments/suggestions, XSS inert); Playwright 3/3 passed on fresh compose stack.
- A25 SOC dashboard: `test_soc_api.py` RBAC/overview/threat filters/overrides drill-down/health no secrets/allowlist/audit; `SocDashboardPage.test.tsx`; App toggle/block tests; Playwright admin SOC toggle and audit filter.
- A26 Simulator/docs/verification: `e2e/mock_google.py` + `docker-compose.e2e.yml` + CI mock-google; `docs/12_google_integration.md`; README rewritten with 9 screenshots captured by `frontend/scripts/capture_screenshots.mjs`; fresh compose Playwright 3 passed (19.9s); backend ruff/format/mypy clean, selected fresh-MySQL DB tests 41 passed (CI runs full suite + coverage >=70%); frontend lint/typecheck/vitest 81/build OK.
- Blocked/honest notes: live Google OAuth/Gmail/PubSub not exercised in CI (needs owner GCP project + client credentials in `.env`); VirusTotal key absent; local full Docker run succeeded on Windows Docker Desktop; CI authoritative for all services/sandbox/coverage.