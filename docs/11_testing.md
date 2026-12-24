# Testing
- Unit: parser, IP extraction, each check, scorer (including overrides and failed modules).
- Integration: real MySQL and Redis in compose; Groq/VirusTotal mocked, plus optional `-m live` tests
  (VirusTotal live lookup skips without `VIRUSTOTAL_API_KEY`).
- Sandbox isolation: static compose/Dockerfile assertions run in unit tests; the runtime container
  probe runs via `scripts/verify_sandbox_isolation.py` (CI compose job) or
  `RUN_DOCKER_TESTS=1 pytest -m docker`.
- E2E: upload samples/*.eml → report → explain → feedback (Playwright).
- Security: SSRF targets, redirect to private IP, XSS email, prompt injection, zip bomb, path traversal.
- ML eval: `ml/eval` scripts write metrics to ml/reports/; never evaluate on training data.
- Fixtures in samples/: clean, spam, phishing text, cloned login page (served locally, allowlisted only
  in test mode), appended-data image, EICAR (generate at test time), PDF with harmless JS, forged headers.
- Phase 9 offline ecosystem e2e: `docker compose -f docker-compose.yml -f docker-compose.e2e.yml up -d --build --wait mysql redis api worker beat frontend mock-groq mock-google`; Playwright covers upload/reader/XSS, admin SOC toggle and Google mock sign-in -> auto Gmail sync/auto-refresh -> auto-routing -> collapsed Forensic Diagnosis -> always-allow -> quarantine -> editable reply/compose attachment -> Sent folder -> unread filters -> settings theme -> SOC audit. Simulator endpoints: `http://127.0.0.1:18081/health`, `/__sim/state`, `/__sim/reset`.
- Phase 8.3 mixed-set evaluation: `python -m ml.eval.evaluate_e2e` runs 57 deterministic synthetic fixtures (`ml/fixtures/mixed/`) through the real offline parser -> four analyzers -> RiskScorer and writes `ml/reports/e2e_eval.{json,md}` (flagged accuracy/precision/recall/F1 1.0, FPR 0.0, severity 57/57, 0 INCOMPLETE); covered by `backend/tests/test_ml_pipeline.py`.
- Pull-to-refresh: `frontend/src/pages/MailInboxPage.test.tsx` covers desktop wheel overscroll, touch pull release states, ignores pull when scrolled down, and enforces the >=1.1 s spinner minimum so fast refreshes never flash.
- Diagrams/PPT: `backend/.venv/Scripts/python.exe scripts/generate_diagrams.py` regenerates all 20 diagram specs to `docs/diagrams/` (15 docs images + 17 slide assets + HTML sources + local root mirrors); `scripts/update_presentations.py` rewrites both local PPT decks and `docs/source/presentation_text.md` matches the image deck.
- Final audit (2026-12-24): backend 535 passed / 3 skipped, coverage 87.64%; frontend 82 passed / 16 files, lint/typecheck/build clean; `python -m app.demo` -> DEMO_OK with 5 complete reports.
