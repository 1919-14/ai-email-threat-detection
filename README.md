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

- **Text** — spam/phishing detection with fine-tuned [Laya](https://github.com/nandhakishorm/laya),
  sender IP trace + geolocation from headers.
- **Link** — DNS/RDAP/TLS/lexical checks, sandboxed browser render, visual brand-clone match,
  page-source review, and a bounded Groq tool-calling agent.
- **Image** — magic bytes, appended data, embedded payload signatures, metadata and weak stego signals.
- **Document** — PDF/Office static checks, YARA, VirusTotal hash lookup (never uploads), no-network sandbox.
- **Score & report** — one 0–100 risk score with evidence, flagged `INCOMPLETE` if any module fails.

## Services (`docker compose up --build`)

| Service | Role | Networks |
|---|---|---|
| `api` | FastAPI REST API, auth, explain, feedback (`127.0.0.1:8000`) | core, web, outbound |
| `worker` | Celery: ingest, parse, analyzers, scoring | core, render, outbound |
| `beat` | Periodic mailbox sync scheduler | core |
| `browser` | Isolated Playwright Chromium renderer for untrusted URLs | render, external |
| `sandbox` | No-network document analysis worker (no network, read-only rootfs) | none |
| `frontend` | React + Vite + Tailwind dashboard (`127.0.0.1:3000`) | web |
| `mysql` | MySQL 8.4 database | core |
| `redis` | Celery broker + cache | core |

## Planned stack

FastAPI · SQLAlchemy 2 + Alembic · MySQL 8.4 · Celery + Redis · Laya + PyTorch · Groq (`openai/gpt-oss-*`) ·
VirusTotal v3 · GeoLite2 · Playwright · React + Vite + Tailwind + Leaflet · Docker Compose · GitHub Actions.

## Repository map

| Path | Purpose |
|---|---|
| `docs/` | Design docs `01`–`11` (context, architecture, DB, modules, API, stack, security, Docker, plan, acceptance, testing) and `docs/diagrams/` |
| `design/design.md` | Hand-drawn design system followed by the frontend |
| `db/schema.sql` | Canonical 11-table MySQL schema |
| `tasks/` | Per-phase checklists and gate tests |
| `AGENTS.md`, `TASKS.md`, `PROGRESS.md`, `DECISIONS.md` | Working rules and live project state |
| `backend/` | FastAPI app, Alembic migrations, tests |
| `browser/` | Playwright render micro-service |
| `sandbox/` | No-network document sandbox worker |
| `frontend/` | React dashboard |
| `ml/` | Dataset scripts, training, evaluation, model reports |
| `samples/` | Synthetic `.eml` and analyzer fixtures |
| `scripts/merge_when_green.sh` | Merges a PR only after every CI check has concluded `SUCCESS` |
| `.github/workflows/ci.yml` | CI: backend, frontend, compose validation and image builds |

## Quick start

```bash
cp .env.example .env        # fill secrets: JWT_SECRET, FERNET_KEY, ADMIN_*, API keys (optional for demo)
docker compose up --build -d
docker compose ps           # all services healthy
curl http://127.0.0.1:8000/health
make test                   # backend pytest + frontend vitest
```

Open the dashboard at http://127.0.0.1:3000. Groq, VirusTotal, GeoLite2 and Gmail/IMAP keys are optional
for the offline demo and tests; without them the affected checks report as unavailable/INCOMPLETE, never
as safe.

### Text model backend

The default `TEXT_MODEL_BACKEND=baseline` uses the bundled TF-IDF baseline
(`backend/app/analyzers/artifacts/text_baseline.joblib`) and works offline in Docker/CI. The optional
Laya backend implements the same `TextModel` interface and typed-question evidence:

```bash
pip install -r backend/requirements-laya.txt
export TEXT_MODEL_BACKEND=laya
export TEXT_MODEL_PATH=convaiinnovations/laya   # or a local fine-tuned checkpoint directory
```

Laya + PyTorch are intentionally not in the default image (the checkpoint is ~0.85 GB). The adapter
chunks subject + body, asks `is_spam`, `is_phishing`, `category`, `urgency` and `credential_request`,
and marks the text module INCOMPLETE if the runtime or checkpoint is missing. Fine-tune and held-out
metric instructions are in [`ml/README.md`](ml/README.md).

### Sender IP and geolocation

The parser traces the sending server from the top (trusted) `Received` headers, skips private/loopback/
link-local addresses and mailbox/ESP provider hops, and supports IPv4/IPv6 and folded or forged header
chains (with anomaly notes). SPF/DKIM/DMARC results from `Authentication-Results` are parsed into
evidence.

For geolocation, the free MaxMind **GeoLite2-City** database (release 2026-12-22) is bundled at
`models/GeoLite2-City.mmdb` through **Git LFS** (run `git lfs install && git lfs pull` after cloning;
attribution and licence texts are in [`models/README.md`](models/README.md)). Docker Compose bind-mounts
`./models` read-only at `/models`, and `GEOIP_DB_PATH` defaults to `/models/GeoLite2-City.mmdb`. For a
local non-container run, set `GEOIP_DB_PATH` to that file. The backend uses `geoip2==5.4.0` lazily. Without
the database (or in a clone that skipped LFS) the sender IP is still shown, but country/city/coordinates
are reported as unavailable instead of failing the report. When a provider hides the origin IP (for
example Gmail webmail), the report shows "Unavailable" for the sending server location. The location is
always labelled as the sending server location, not the person's location, and headers can be forged.

## Roadmap

Tracked in GitHub Issues and Milestones:

1. **M1 — End-to-end slice:** Phase 0 setup & CI, Phase 1 DB + auth, Phase 2 ingest + parse, Phase 3 vertical slice.
2. **M2 — Deep analyzers:** Phase 4 text + geolocation, Phase 5 link + Groq agent, Phase 6 image + document.
3. **M3 — Harden & deliver:** Phase 7 explain, feedback & dashboard, Phase 8 harden/evaluate/deliver, Final audit (A1–A17).

Start with [`AGENTS.md`](AGENTS.md), then [`docs/01_context.md`](docs/01_context.md) and [`TASKS.md`](TASKS.md).
Every change lands through a branch, a PR with green CI, and a squash merge.
