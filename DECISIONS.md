# Decisions
| Date | Decision | Why |
|---|---|---|
| setup | FastAPI over Django | slides allowed either; lighter for this API |
| setup | 11-table ER is canonical | matches final deck |
| setup | Groq for agent and explanation only; Laya stays classifier | keeps the designed method |
| 2026-12-22 | Laya = `laya` PyPI package 0.6.0 (Apache-2.0), repo https://github.com/nandhakishorm/laya. `laya.Agent()` loads the English encoder checkpoint by default; typed decisions via `agent.predict(text, spec)` | Verified from PyPI metadata; user confirmed the repo |
| 2026-12-22 | Groq model IDs `openai/gpt-oss-120b` and `openai/gpt-oss-20b` confirmed on Groq docs (131k context). Free-tier limits are account-specific and not assumed in code | Checked console.groq.com/docs/models on 2026-12-22 |
| 2026-12-22 | VirusTotal public API: 500 requests/day, 4 requests/minute; hash lookup only, never upload | Checked docs.virustotal.com public-vs-premium page |
| 2026-12-22 | Frontend design system lives in `design/design.md`; wobbly radius tokens in `frontend/src/theme/tokens.ts` | User-supplied hand-drawn design system |
| 2026-12-22 | Handoff pack promoted from `context/` to repo root (`docs/`, `db/`, `tasks/`, `AGENTS.md`, `TASKS.md`, `PROGRESS.md`, `DECISIONS.md`, `MASTER_PROMPT.md`, `.env.example`, `docker-compose.yml`) | Matches layout in docs/02 and paths referenced by docs |
| 2026-12-22 | Stack versions pinned: Python 3.12 (Docker), FastAPI 0.168.4, SQLAlchemy 2.1.10, Alembic 1.20.1, Celery 5.7.0, Pydantic 2.14.4; frontend React 19, Vite 8, TypeScript 6, Tailwind CSS 3.4 (classic config), Vitest 5, ESLint 10 | Resolved from PyPI/npm on 2026-12-22; CPU-first |
| 2026-12-22 | Celery app exposed as `app.workers.celery_app:celery_app` with `app = celery_app` alias; beat schedule file `/tmp/celerybeat-schedule` | Compose commands and healthchecks |
| 2026-12-22 | Frontend served by `nginxinc/nginx-unprivileged:1.27-alpine` on container port 8080, host `127.0.0.1:3000`; nginx proxies `/api/` to `http://api:8000` | Non-root image and same-origin API access without exposing CORS |
| 2026-12-22 | Sandbox is a long-running no-network worker watching `/data/jobs/inbox` and writing `/data/jobs/results`; health via `/tmp/sandbox_ready` heartbeat | No Docker socket is mounted, so jobs go through the shared volume |
| 2026-12-22 | Fonts bundled locally via `@fontsource/kalam` and `@fontsource/patrick-hand` | Offline dashboard and deterministic CI builds |
| 2026-12-22 | `merge_when_green.sh` canonical copy at `scripts/merge_when_green.sh`; root file is a thin wrapper | One script gates every PR merge |
| 2026-12-23 | `mysql` and `redis` publish no host ports in `docker-compose.yml`; local host-side tools/tests use a temporary override (`127.0.0.1:13306:3306`, `127.0.0.1:16379:6379`, extra non-internal network) | Port publishing on an `internal: true` network never bound; keeps default stack internal and avoids clashing with a host MySQL on 3306 |
| 2026-12-23 | DB tests skip with a message when `DATABASE_URL` is unset/unreachable; CI sets it against the MySQL 8.4 service | Keeps unit tests runnable without Docker while gating migrations/constraints in CI |
| 2026-12-23 | Passwords: Argon2id (time_cost=3, memory_cost=65536, parallelism=4, hash_len=32); tokens: HS256 JWT with `sub`/`role`/`type`/`iat`/`exp`, `JWT_EXPIRE_MINUTES` default 60; role for RBAC is read from the DB user row, not trusted from the token claim | Explicit, documented parameters; revocation via DB lookup |
| 2026-12-23 | Compose `api` start command: `alembic upgrade head && python -m app.db.seed && exec uvicorn ...`; seed is idempotent and skips when `ADMIN_EMAIL`/`ADMIN_PASSWORD` are unset | Migrations/seed run once before serving; no secret printed or logged |
| 2026-12-23 | Raw MIME stored content-addressed at `<MAIL_STORE_DIR>/accounts/<account_id>/<sha256[:2]>/<sha256>.eml`; DB `raw_path` holds that path; writes are temp-file + `os.replace` | User filenames never touch the filesystem; dedupe by hash and safe concurrent retries |
| 2026-12-23 | `message_hash` = SHA-256 of exact raw MIME; `message_id` = unfolded `Message-ID` header (compat32 parser, whitespace-collapsed, max 512), falling back to `message_hash` | Strict header parsing truncates folded Message-IDs; header is absent in synthetic mail |
| 2026-12-23 | Local uploads go to a built-in account (`provider=eml`, `address=local-uploads@localhost`, `auth_type=none`) auto-created on first upload; upload returns 201 for new, 200 with `duplicate=true` for an existing `(account_id, message_hash)` | Analysts cannot create accounts but may upload `.eml`; same file twice is idempotent |
| 2026-12-23 | `POST /api/v1/emails/upload` accepts only `.eml` filenames, rejects empty files (422), and enforces `MAX_EMAIL_BYTES` while streaming chunks (413) | Upload size limits per docs/07; never buffer unbounded input |
