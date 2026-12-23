# Phase 7: Explain, feedback, dashboard

## Tasks
- [x] ExplanationService with redaction and caching
- [x] feedback API and export
- [x] report detail with evidence and map
- [x] admin pages
- [x] sanitised email view

## Gate tests
- [x] explain cached
- [x] XSS fixture harmless
- [x] Playwright e2e

Gate evidence: `test_explanations.py` (cached explain), `ReportDetailPage.xss.test.tsx` + e2e XSS fixture, CI `e2e` job running `frontend/e2e/flow.spec.ts` against the compose stack with mock Groq.
