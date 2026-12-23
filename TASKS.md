# Top task list
Do phases in order (4-6 may be parallel). Tick a phase only after its gate passes and earlier tests still pass.

- [x] Phase 0: Setup → tasks/phase_0_setup.md | gate: compose config valid; all services healthy; GET /health 200
- [x] Phase 1: Database and auth → tasks/phase_1_database.md | gate: migrate up and down on empty MySQL; constraint tests; role access tests
- [x] Phase 2: Ingest and parsing → tasks/phase_2_ingest_parse.md | gate: parser fixtures pass; resync creates no duplicates; oversize and zip-bomb handled
- [x] Phase 3: Vertical slice → tasks/phase_3_vertical_slice.md | gate: sample .eml produces report in UI; a crashing analyzer yields INCOMPLETE
- [ ] Phase 4: Text and geolocation → tasks/phase_4_text_geo.md | gate: A5 metrics report; header fixtures including forged
- [ ] Phase 5: Link analyzer and agent → tasks/phase_5_link_agent.md | gate: A7 fixture metrics; SSRF tests; injection and Groq-down tests
- [ ] Phase 6: Image and document → tasks/phase_6_image_document.md | gate: A9 and A10 fixtures; no network inside sandbox; VT quota and error tests
- [ ] Phase 7: Explain, feedback, dashboard → tasks/phase_7_dashboard.md | gate: explain cached; XSS fixture harmless; Playwright e2e
- [ ] Phase 8: Harden, evaluate, deliver → tasks/phase_8_harden_demo.md | gate: every item in docs/10 passes
- [ ] Final audit: docs/10_acceptance_criteria.md all pass
