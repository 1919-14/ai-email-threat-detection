# AI-Powered Email Threat Detection, Geolocation & Forensic Intelligence Platform

An AI-powered email threat detection, geolocation and forensic intelligence platform. It connects to a
mailbox (Gmail API or IMAP), splits every email into text/headers, links, images and documents, analyses
each part with a dedicated module, traces the sender IP's location, and gives the security analyst one
explainable risk score and a saved forensic report.

> Minor project — IIST Indore, Dept. of AI & ML. Guide: Ms. Payal Sachdeva.
> Team: V S S K Sai Narayana, Sujeet Sahni, Sujeet Jaiswal.

## Pipeline

```
Ingest -> Parse -> [ Text | Link | Image | Document ] in parallel -> Score -> Report
                                                                       (Explain & Feedback on demand)
```

- **Text** — spam/phishing detection with fine-tuned Laya, sender IP trace + geolocation from headers.
- **Link** — DNS/RDAP/TLS/lexical checks, sandboxed browser render, visual brand-clone match, page-source
  review, and a bounded Groq tool-calling agent.
- **Image** — magic bytes, appended data, embedded payload signatures, metadata and weak stego signals.
- **Document** — PDF/Office static checks, YARA, VirusTotal hash lookup (never uploads), no-network sandbox.
- **Score & report** — one 0–100 risk score with evidence, flagged `INCOMPLETE` if any module fails.

## Planned stack

FastAPI · SQLAlchemy 2 + Alembic · MySQL 8.4 · Celery + Redis · Laya + PyTorch · Groq (`openai/gpt-oss-*`) ·
VirusTotal v3 · GeoLite2 · Playwright · React + Vite + Tailwind + Leaflet · Docker Compose · GitHub Actions.

## Repository map

| Path | Purpose |
|---|---|
| [`context/`](context/) | Handoff pack: design docs `01`–`11`, diagrams, DB schema, phase task lists |
| [`context/docs/diagrams/`](context/docs/diagrams/) | Flowchart, DFDs, use cases, ER, class and sequence diagrams |
| [`merge_when_green.sh`](merge_when_green.sh) | Merges a PR only after every CI check has concluded `SUCCESS` |
| `backend/`, `browser/`, `sandbox/`, `frontend/`, `ml/`, `samples/` | Application code (built from Phase 0 onward) |

Start with [`context/AGENTS.md`](context/AGENTS.md), then
[`context/docs/01_context.md`](context/docs/01_context.md) and
[`context/TASKS.md`](context/TASKS.md).

## Roadmap

Tracked in GitHub Issues and Milestones:

1. **M1 — End-to-end slice:** Phase 0 setup & CI, Phase 1 DB + auth, Phase 2 ingest + parse, Phase 3 vertical slice.
2. **M2 — Deep analyzers:** Phase 4 text + geolocation, Phase 5 link + Groq agent, Phase 6 image + document.
3. **M3 — Harden & deliver:** Phase 7 explain, feedback & dashboard, Phase 8 harden/evaluate/deliver, Final audit (A1–A17).

## Status

Design and plan are complete; implementation starts at Phase 0. Every change lands through a branch, a PR
with green CI, and a squash merge.
