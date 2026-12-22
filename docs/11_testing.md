# Testing
- Unit: parser, IP extraction, each check, scorer (including overrides and failed modules).
- Integration: real MySQL and Redis in compose; Groq/VirusTotal mocked, plus optional `-m live` tests.
- E2E: upload samples/*.eml → report → explain → feedback (Playwright).
- Security: SSRF targets, redirect to private IP, XSS email, prompt injection, zip bomb, path traversal.
- ML eval: `ml/eval` scripts write metrics to ml/reports/; never evaluate on training data.
- Fixtures in samples/: clean, spam, phishing text, cloned login page (served locally, allowlisted only
  in test mode), appended-data image, EICAR (generate at test time), PDF with harmless JS, forged headers.
