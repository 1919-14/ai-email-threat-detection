# Acceptance criteria (numeric targets are proposed)
- [x] A1 Clean clone + .env + `docker compose up --build`: all services healthy.
- [x] A2 Admin can log in, add an account and see system status; analyst cannot use admin APIs.
- [x] A3 .eml upload and IMAP sync work; Gmail works with real OAuth credentials; no duplicates on resync; mail stays unread.
- [x] A4 Parser passes the fixture suite (multipart, HTML, nested, bad charset, attachments, malformed).
- [x] A5 Text: F1 ≥ 0.95 and false-positive rate ≤ 3% on a held-out set; metrics vs baseline documented.
- [x] A6 Sender IP/geo shown when present, "unavailable" otherwise.
- [x] A7 Link: recall ≥ 0.85 and precision ≥ 0.85 on ≥50 labelled local fixtures; brand clone detected.
- [x] A8 Agent stays within step/time limits, survives prompt-injection fixtures, works with Groq down.
- [x] A9 Image fixtures (appended data, fake extension, embedded archive) flagged; clean images not.
- [x] A10 EICAR, macro and PDF-JavaScript fixtures flagged; sandbox verified to have no network.
- [x] A11 Every processed email has one report with four module results; failures show INCOMPLETE.
- [x] A12 Explain calls Groq only on click; second click uses the saved text.
- [x] A13 Feedback saved and exportable.
- [x] A14 SSRF, auth, XSS and secret-leak tests pass.
- [x] A15 Typical email (no live rendering) reported in ≤ 30 s on CPU.
- [x] A16 Backend coverage ≥ 70%; e2e demo test passes; `make demo` seeds and runs the demo.
- [x] A17 README, setup guide, model card, limitations and viva demo script written.

## Phase 9 consumer ecosystem acceptance (A18+)

- [x] A18 Role model: `admin` is the single owner/SOC role; all other accounts are `user`; legacy `analyst` rows migrate to `user`; users get 404 on cross-tenant email/report/action and 403/no nav on admin/SOC routes and APIs.
- [x] A19 Google OAuth: authorization code + PKCE S256 + single-use state + single-use SPA exchange code (no JWT in URL); login UI is Google-only with the configured ADMIN_EMAIL Google account promoted to admin; login auto-connects Gmail; ready probe `/auth/google/status`; tokens Fernet-encrypted at rest and never exposed in API/UI/logs; no raw Gmail password/token UI and `POST /accounts` rejects `provider=gmail`.
- [x] A20 Gmail sync: full and incremental history sync with 404/410 fallback, idempotent ingestion, bounded retries, no delete/trash; Pub/Sub endpoint verifies shared secret or OIDC JWT, dedupes `messageId`, queues incremental sync; watch created on connect and renewed by beat.
- [x] A21 Labels/folders/routing: AI-Quarantine/AI-Verified/Special-Queue/AI-Folder-* cache; diff-only `messages.modify`; auto-routing low->AI-Verified, high/critical phishing->AI-Quarantine, spam-style high/critical->Spam, trusted sender->Special Queue; user mark-spam->Spam; Gmail failure audits error and returns retryable 503 with no local folder change.
- [x] A22 Special Queue allowlist: per-user email/domain CRUD + validation + 409 duplicates + audit; domain matches exact/subdomains not look-alikes; pre-inference bypass creates complete low-risk report with skipped `trusted_sender_bypass` verdicts and routes Special Queue; removal restores normal analysis for future mail.
- [x] A23 Explicit compose/reply/send: `confirmed=true` required; connected Gmail + `gmail.send`; rate limit; plain-text HTML stripping; reply threading headers + auto recipient/`Re:` subject (editable, Gmail thread id when available); safe attachments limits; every attempt audited; failure returns 502 without fake success; successful sends store Sent-folder copies; analyzers/workers/reports never send; no delete/trash endpoints anywhere.
- [x] A24 Consumer inbox/reader: Gmail-like sketch shell with Compose, All mail/Sent/standard/custom folders, unread counts that decrease on read, bright UNREAD vs muted READ rows, read-state/risk/INCOMPLETE filters, auto-sync + 5s auto-refresh with loader bar/pull-down, search, Analyse custom mail sidebar dialog (no upload bars), Settings themes/reading prefs in localStorage; reader shows content first with collapsed Forensic Diagnosis (score/category/logo; expands to full evidence; INCOMPLETE always NOT fully verified/never safe), non-clickable links, attachment metadata, read/unread action, editable Reply prefill, compose attachments + recipient suggestions, feedback only on spam/quarantine mail.
- [x] A25 SOC dashboard: admin-only header toggle SOC view/Back to inbox at `#/soc`; `/api/v1/soc/*` all admin-only (401/403); overview metrics, global filterable threat queue with quarantine/verify/spam/inbox overrides and drill-down, account/sync/watch health without secrets, allowlist oversight, mailbox audit filters.
- [x] A26 Offline simulator + docs + verification: local mock Google OAuth/Gmail/PubSub simulator (synthetic samples, no real tokens); Playwright e2e covers mocked Google sign-in, auto sync/refresh, reader/forensic, allowlist, quarantine, editable reply/compose attachments, Sent folder, unread filters, settings theme, admin SOC; backend DB tests, frontend Vitest/build, compose validation/build and coverage >=70% recorded; GCP setup/scopes/privacy/limitations/viva demo documented in `docs/12`.