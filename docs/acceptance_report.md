# Acceptance report (A1-A17)

Living evidence log for `docs/10_acceptance_criteria.md`. Updated after Phase 8 runs; final audit entries are
completed in P8.3 with exact commands, observed output, date and commit SHA.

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

## A16 - Backend coverage >= 70%; e2e demo test passes; `make demo` seeds and runs demo

Status: **PASS** (CI enforces `--cov-fail-under=70`; demo seed/script covered by DB tests and CI compose e2e job).

Evidence:
- `backend/app/demo.py`: deterministic offline seed (`python -m app.demo`) forces offline env (no Groq/VirusTotal/
  live link rendering/sandbox), seeds admin + demo analyst, demo EML mailbox account, one Demo Bank reference
  page with stored synthetic PNG screenshot, and ingests/analyses `samples/{clean,spam,phishing-text,forged-headers,xss}.eml`
  via the real parse/extract/pipeline path; idempotent on rerun; prints `DEMO_OK` JSON summary.
- `Makefile` `demo` target brings up the compose stack (`up -d --build --wait`) and runs `python -m app.demo`
  in the api container.
- CI backend job runs `pytest --cov=app --cov-report=term-missing --cov-fail-under=70`; e2e job runs
  `python -m app.demo` inside the compose stack after Playwright and asserts `DEMO_OK` + complete reports.
- DB test `backend/tests/test_demo.py` covers deterministic seeding, counts, idempotency and report completeness.

## Pending final audit entries
- A1-A13, A16, A17 are completed in P8.2/P8.3 with exact commands and observed outputs.

## Phase 9 ecosystem acceptance (A18–A26)

Date: 2026-12-24. Branch `p9-9/simulator-docs` (local verification + CI; live Google blocked on owner credentials).

- A18 Roles/tenant isolation: `test_migrations.py` role migration analytics→user; `test_mail_state.py`, `test_soc_api.py`, `test_allowlist.py`, `test_gmail_send.py`, `test_gmail_routing.py`, `test_tenant_isolation.py` (404 cross-tenant, 403 SOC for user, 401 anonymous).
- A19 Google OAuth: `test_google_oauth.py` (PKCE/state single-use, exchange code, auto-connect, encrypted vault, no secrets in responses, gmail raw-create 400, status probe); simulator contract `SIMULATOR_OK`; Playwright Google mock login.
- A20 Gmail sync/PubSub: `test_gmail_client.py`, `test_gmail_sync.py`, `test_gmail_pubsub.py`, `test_sync_tasks.py`; fresh compose e2e auto-sync + history sync + watch active.
- A21 Labels/folders/routing: `test_gmail_routing.py` (label cache/diff modify/failure retryable/no DB change/tenant), new auto-spam vs phishing test; Playwright shows AI-Quarantine/Spam/Verified/Special Queue routing.
- A22 Allowlist: `test_allowlist.py` (normalization/matching CRUD/409/audit/tenant/bypass/removal/Gmail label failure).
- A23 Explicit send: `test_gmail_send.py` (confirmation/scope/rate limit/MIME/threading/attachments/audit/failure/no auto-send scan, editable reply To/subject, Sent copy), frontend ComposeModal tests (confirmation, attachments, suggestions, reply retry/401).
- A24 Consumer inbox/reader: Vitest 81 passed/16 files (read filters/count refresh/loader bar, collapsed forensic then expand, feedback only quarantine/spam, reply editable fields, Sent reader, settings theme/prefs, compose attachments/suggestions, XSS inert); Playwright 3/3 passed on fresh compose stack.
- A25 SOC dashboard: `test_soc_api.py` RBAC/overview/threat filters/overrides drill-down/health no secrets/allowlist/audit; `SocDashboardPage.test.tsx`; App toggle/block tests; Playwright admin SOC toggle and audit filter.
- A26 Simulator/docs/verification: `e2e/mock_google.py` + `docker-compose.e2e.yml` + CI mock-google; `docs/12_google_integration.md`; README rewritten with 9 screenshots captured by `frontend/scripts/capture_screenshots.mjs`; fresh compose Playwright 3 passed (19.9s); backend ruff/format/mypy clean, selected fresh-MySQL DB tests 41 passed (CI runs full suite + coverage >=70%); frontend lint/typecheck/vitest 81/build OK.
- Blocked/honest notes: live Google OAuth/Gmail/PubSub not exercised in CI (needs owner GCP project + client credentials in `.env`); VirusTotal key absent; local full Docker run succeeded on Windows Docker Desktop; CI authoritative for all services/sandbox/coverage.