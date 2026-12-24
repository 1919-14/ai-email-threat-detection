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