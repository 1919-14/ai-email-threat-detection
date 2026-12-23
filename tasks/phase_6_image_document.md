# Phase 6: Image and document

## Tasks
- [x] image checks
- [x] PDF, Office, YARA static checks
- [x] VirusTotal client with cache and rate limit
- [x] sandbox job protocol and isolation

## Gate tests
- [x] A9 and A10 fixtures
- [x] no network inside sandbox
- [x] VT quota and error tests

Gate: image fixtures (appended data, fake extension, embedded archive; clean images pass), document
fixtures (generated EICAR, macro project, compressed PDF JavaScript; clean PDF/DOCX pass), VirusTotal
hash-only cache/rate/error/unknown tests, static compose isolation assertions and runtime container
isolation verification via `scripts/verify_sandbox_isolation.py` (run in CI `compose` job).
