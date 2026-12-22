# Implementation plan
Strategy: vertical slice first (upload .eml → parse → rule-based verdicts → score → report → UI),
then replace each simple analyzer with the full one behind the same interface.

| Phase | Outcome | Depends | Main risk → fallback |
|---|---|---|---|
| 0 Setup | compose, CI, skeleton, health | - | heavy ML images → CPU wheels, separate layer |
| 1 DB + auth | schema, migrations, roles | 0 | - |
| 2 Ingest + parse | .eml, IMAP, Gmail | 1 | Gmail OAuth setup → IMAP and .eml first |
| 3 Slice | queue, Verdict, scorer, report, basic UI | 2 | - |
| 4 Text + geo | Laya, baseline, IP trace | 3 | Laya fine-tune weak → ship best model, report both |
| 5 Link + agent | DNS, browser, visual, source, Groq agent | 3 | live pages unstable → local fixtures |
| 6 Image + document | static checks, VT, sandbox | 3 | VT quota → cache |
| 7 Explain + feedback + UI | full dashboard | 3 | Groq limits → cache, template |
| 8 Harden + evaluate + demo | security tests, metrics, docs | all | - |

Phases 4, 5, 6 are independent, so three members can own one each.
Milestones: M1 end of phase 3 (demo end to end), M2 phases 4-6, M3 phase 8.
