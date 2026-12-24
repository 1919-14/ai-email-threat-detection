# MailSketch — AI-Powered Email Threat Detection, Geolocation & Forensic Intelligence

<p align="center">
  <img src="docs/brand/mailsketch-logo.png" alt="MailSketch logo — AI email threat detection and forensic inbox" width="520">
</p>

MailSketch (the AI-Powered Email Threat Detection, Geolocation & Forensic Intelligence Platform) is a
complete consumer email-security workspace with a hand-drawn sketch theme. Customers and the owner/SOC
admin sign in with Google (the configured `ADMIN_EMAIL` Google account gets the admin role), connect their Gmail through Google OAuth 2.0, and use a Gmail-like inbox
while four independent analyzers inspect wording, links, images and documents. Every email becomes one
explainable 0–100 risk score and a saved forensic report; AI automatically routes mail into
**AI-Quarantine**, **Spam**, **AI-Verified**, **Special Queue** or Inbox.

> Minor project — IIST Indore, Dept. of AI & ML. Guide: Ms. Payal Sachdeva.
> Team: V S S K Sai Narayana, Sujeet Sahni, Sujeet Jaiswal.

## Screenshots (actual app, captured with Playwright)

Brand assets: [`docs/brand/mailsketch-logo.svg`](docs/brand/mailsketch-logo.svg) /
[`mailsketch-logo.png`](docs/brand/mailsketch-logo.png) (horizontal wordmark),
[`mailsketch-icon.png`](docs/brand/mailsketch-icon.png) (app icon) and
[`frontend/public/favicon.svg`](frontend/public/favicon.svg) (favicon, with PNG fallbacks
`favicon-32.png` / `apple-touch-icon.png`). Regenerate PNGs with
`node scripts/render_brand_assets.mjs`.

All screenshots were captured from the running Docker stack using
`frontend/scripts/capture_screenshots.mjs` (`npx playwright` / Chromium) with synthetic demo and mock
Google data — no personal mailbox content.

Regenerate (with the stack from section 6 running and demo data seeded):

```bash
CAPTURE_ADMIN_EMAIL=owner@example.com CAPTURE_ADMIN_PASSWORD=<password> \
  node frontend/scripts/capture_screenshots.mjs
```

| Login (Google OAuth only) | Inbox (dark contrast, unread/read, filters) |
|---|---|
| ![Login](docs/screenshots/login.png) | ![Inbox](docs/screenshots/inbox.png) |

| Reader — content first, Forensic Diagnosis collapsed | Reader — Forensic Diagnosis expanded |
|---|---|
| ![Reader collapsed](docs/screenshots/reader-content-collapsed.png) | ![Reader expanded](docs/screenshots/reader-forensic-expanded.png) |

| Compose — recipient suggestions + attachments | Settings — theme & reading options |
|---|---|
| ![Compose](docs/screenshots/compose-attachments.png) | ![Settings](docs/screenshots/settings.png) |

| Connected Gmail + synced inbox (offline simulator) | Trusted senders (Special Queue allowlist) |
|---|---|
| ![Gmail connected](docs/screenshots/gmail-connected-inbox.png) | ![Trusted senders](docs/screenshots/trusted-senders.png) |

| SOC control room (admin-only) |
|---|
| ![SOC dashboard](docs/screenshots/soc-dashboard.png) |

## Architecture & design diagrams (updated for Phase 9)

All architecture, ER, DFD, UML and activity diagrams were regenerated from the current
implementation (`scripts/generate_diagrams.py` → HTML sources in `docs/diagrams/src/` → PNG/JPEG
renders) in the hand-drawn sketch style. Every image below is committed in `docs/diagrams/`; the
slide-sized copies live in `docs/diagrams/slides/` and are embedded in both PowerPoint decks.
Regenerate all diagrams with:

```bash
backend/.venv/Scripts/python.exe scripts/generate_diagrams.py
```

### Architecture overview

![Current architecture](docs/diagrams/15_architecture.png)

End-to-end deployed view: React SPA (consumer inbox/reader, Google sign-in, compose/reply, trusted
senders, settings, admin SOC view), FastAPI application core (auth + Google OAuth/PKCE, tenant-scoped
mail/folders/actions, allowlist, explicit send, reports/explain/feedback, admin + SOC APIs), Celery
worker/beat (Gmail sync, parsing, four analyzers, scoring, auto-routing, watch renewal), MySQL 8.4 +
Redis, the isolated browser renderer and no-network document sandbox, and the external boundaries
(Google OAuth/Gmail/PubSub or local mock-google, optional Groq, optional VirusTotal, GeoLite2).

### Flowcharts

| System flowchart — end-to-end pipeline | System flowchart (1 of 2) — ingest, parse, analyzers |
|---|---|
| ![Flowchart](docs/diagrams/01_flowchart.png) | ![Flowchart 1](docs/diagrams/slides/slide08_flowchart_1.png) |

- `01_flowchart.png`: full flow from Gmail sync/.eml upload/read-only IMAP through parsing, the
  Special Queue allowlist shortcut, four independent analyzers, risk scoring, saved report and
  auto-routing to AI-Verified / AI-Quarantine / Spam / Inbox / Special Queue.
- `slide08_flowchart_1.png` / `slide09_flowchart_2.png`: the same pipeline split across two slides
  for the presentation decks (ingest → verdicts; scoring → routing → consumer/SOC actions).

### Data Flow Diagrams (DFD)

| Level 0 — context | Level 1 — processes and stores |
|---|---|
| ![DFD level 0](docs/diagrams/07_dfd_level0.jpeg) | ![DFD level 1](docs/diagrams/08_dfd_level1.jpeg) |

| Level 1 actions — scoring, reporting, consumer/SOC | Level 2 — all sub-processes |
|---|---|
| ![DFD level 1 actions](docs/diagrams/slides/slide12_dfd1_actions.png) | ![DFD level 2](docs/diagrams/02_dfd_level2.png) |

- **Level 0 context (`07_dfd_level0.jpeg`)**: MailSketch exchanges mail, identity, evidence and
  actions with four external groups — the user (browser), Google OAuth/Gmail/PubSub, optional AI/DNS
  services (Groq, VirusTotal, DNS/RDAP/TLS) and the owner/SOC admin.
- **Level 1 (`08_dfd_level1.jpeg`)**: concrete processes and data stores — OAuth/Gmail sync, parse
  and context extraction, trusted-sender check, four analyzers (text/link/image/document),
  risk scoring, report persistence and auto-routing; stores are MySQL (`mail_account`, `email`,
  `link`, `attachment`, `sender_geo`, `threat_report`, `analysis_result`, `allowed_sender`,
  `mailbox_action_audit`, `gmail_label`, `gmail_push_event`, `oauth_state`), the raw MIME volume and
  Redis.
- **Level 1 actions (`slide12_dfd1_actions.png`)**: the output half — score → save report → route →
  reader/actions → audit.
- **Level 2 overview (`02_dfd_level2.png`)**: sub-processes of the four analyzers, scorer, report
  pipeline, consumer actions and SOC oversight. Slide strips split it into detection 1/3
  (text + link), detection 2/3 (image + document) and scoring/reporting/actions 3/3.

### Use cases

| Use case diagram — consumer + admin/SOC roles | Use case details — implemented end-to-end goals |
|---|---|
| ![Use cases](docs/diagrams/03_use_case.png) | ![Use case details](docs/diagrams/04_use_case_detail.png) |

- `03_use_case.png`: `user` (customer) use cases (Google sign-in, Gmail sync/.eml upload, inbox,
  reader, Forensic Diagnosis, allowlist, compose/reply) versus `admin` (owner/SOC) use cases
  (accounts, reference pages, global SOC queue, audit, feedback export), with Google OAuth/Gmail
  and optional AI/DNS supporting actors.
- `04_use_case_detail.png`: four goal columns — auth & Gmail sync, analyze & route, consumer inbox,
  admin/SOC — with the implemented call/decision path for each step.

### Entity-Relationship diagrams

| Conceptual ER — current ecosystem | Canonical ER + Phase 9 tables (migrations 0001–0008) |
|---|---|
| ![ER conceptual](docs/diagrams/05_er_conceptual.png) | ![ER canonical](docs/diagrams/06_er_canonical.png) |

- `05_er_conceptual.png`: high-level entities — USER (`analyst` table), MAIL_ACCOUNT, EMAIL,
  THREAT_REPORT, ALLOWED_SENDER, OAuth/label/push state, sender geo/link/attachment,
  analysis results, explanation/feedback/reference pages and mailbox action audit.
- `06_er_canonical.png`: physical MySQL 8.4 schema — the 11 canonical tables plus Phase 9 tables
  `allowed_sender`, `mailbox_action_audit`, `gmail_label`, `gmail_push_event`, `oauth_state`, with
  keys, ownership chains (`user → mail_account → email → report`) and documented additions
  (`google_sub`, encrypted Gmail tokens, folder/labels, read state, sent recipients).
  `db/schema.sql` matches this schema and migrations `0001`–`0008`.

### UML class diagrams

| Class diagram (1 of 2) — ingest, parsing, analyzers, verdict contract | Class diagram (2 of 2) — scoring, reporting, services, storage |
|---|---|
| ![Class diagram 1](docs/diagrams/09_class_1.png) | ![Class diagram 2](docs/diagrams/10_class_2.png) |

- `09_class_1.png`: `Analyzer` abstract contract and the four concrete analyzers plus `EmailParser`,
  `EmailContext`, `Verdict`/`EvidenceItem`, `RiskScorer`, ingest connectors,
  `OAuthState`/token vault, `GmailSyncService` and intel clients.
- `10_class_2.png`: `RiskScorer`, `ThreatReport`/`AnalysisResult`, `ExplanationService`,
  `FeedbackService`, `SocService`, `GmailSyncService`, routing/label service, `GmailSendService`,
  `AllowlistService`, `GoogleOAuthService`, FastAPI layer, Celery tasks, SQLAlchemy/Alembic,
  React SPA and the offline simulator/evaluation harness.

### UML sequence diagrams

| Sequence (1 of 2) — Google sign-in and Gmail ingestion | Sequence (2 of 2) — reader, explicit actions and SOC |
|---|---|
| ![Sequence 1](docs/diagrams/11_sequence_1.png) | ![Sequence 2](docs/diagrams/12_sequence_2.png) |

- `11_sequence_1.png`: OAuth/PKCE + single-use state → callback/token vault → SPA exchange code →
  Gmail full/incremental sync or Pub/Sub push → Celery parse/context/analyzers → persisted report
  and auto-routing.
- `12_sequence_2.png`: opening the reader (content first, local read state), Forensic Diagnosis
  expansion, click-only cached Explain, explicit mailbox actions with diff-only Gmail modify and
  audit, confirmed Compose/Reply send + Sent copy, feedback and admin SOC views.

### UML activity diagrams

| Activity (1 of 2) — ingest to verdicts and risk score | Activity (2 of 2) — routing, reader actions, feedback, SOC |
|---|---|
| ![Activity 1](docs/diagrams/13_activity_1.png) | ![Activity 2](docs/diagrams/14_activity_2.png) |

- `13_activity_1.png`: flow with the trusted-sender shortcut and four parallel analyzer branches
  joining into risk scoring and a persisted report with four module rows; any failed module marks
  the report INCOMPLETE.
- `14_activity_2.png`: auto-routing to AI-Verified, AI-Quarantine, Spam, Inbox or Special Queue,
  Gmail label modification + audit, consumer reader actions (Forensic Diagnosis, Explain, feedback,
  explicit actions, settings/local read state), explicit Compose/Reply send and the admin-only SOC
  dashboard/audit trail.

### Original sketch

![Original hand-drawn sketch](docs/diagrams/00_original_sketch.jpeg)

The original hand-drawn sketch that established the visual language, retained as background; the
canonical schema is `06_er_canonical.png` + `db/schema.sql`.

## Architecture

```
                       ┌──────────────────────────────────────────────┐
 Browser (React+Vite)  │ MailSketch UI                                │
   #/inbox #/emails/:id│ Login/Google OAuth  #/oauth exchange         │
   #/allowlist         │ Gmail-like inbox: filters, unread counts,     │
   #/settings          │ bright UNREAD vs muted READ, collapsed        │
   #/admin             │ Forensic X-Ray, compose/reply attachments,    │
   #/soc (admin)       │ suggestions, themes in localStorage           │
                       └───────────────┬──────────────────────────────┘
                                       │ /api/v1 (JWT, role admin|user)
                       ┌───────────────▼──────────────────────────────┐
                       │ FastAPI API (app/api)                        │
                       │ auth + Google OAuth/PKCE, Gmail connect,      │
                       │ Gmail Pub/Sub webhook, emails/folders/actions,│
                       │ allowlist, send, reports/explain/feedback,    │
                       │ accounts, SOC dashboard (admin only)          │
                       └───┬───────────┬───────────────┬──────────────┘
                           │           │               │
            ┌──────────────▼─┐  ┌──────▼──────┐  ┌─────▼──────────────┐
            │ MySQL 8.4      │  │ Redis 7     │  │ Celery worker+beat │
            │ (Alembic 0001- │  │ broker/     │  │ Gmail sync/history │
            │  0008)         │  │ cache       │  │ parse, analyze,    │
            │ mail_store     │  └─────────────┘  │ score, auto-route, │
            │ volume raw MIME│                   │ watch renewal,     │
            └────────────────┘                   │ mailbox sync       │
                                                 └───┬────────────┬───┘
                                                     │            │
                                          ┌──────────▼───┐  ┌─────▼──────────┐
                                          │ browser      │  │ sandbox        │
                                          │ Chromium     │  │ no-network     │
                                          │ renderer     │  │ doc/eicar/YARA │
                                          └──────────────┘  └────────────────┘
 External boundaries: Gmail API + Google OAuth/PubSub (or local mock-google),
 DeepSeek (TokenRouter) explainer/agent with Groq fallback, optional VirusTotal hash-only lookup, GeoLite2.
```

### Services (Docker Compose)

| Service | Role | Networks |
|---|---|---|
| `api` | FastAPI REST API, auth, OAuth/Gmail, allowlist, send, SOC, explain/feedback (`127.0.0.1:8000`) | core, web, outbound |
| `worker` | Celery: Gmail sync, ingest, parse, four analyzers, scoring, auto-routing, watch renewal | core, render, outbound |
| `beat` | Periodic mailbox sync + Gmail watch renewal | core, outbound (e2e) |
| `browser` | Isolated Playwright Chromium renderer for untrusted URLs | render, external |
| `sandbox` | No-network document analysis worker (no network, read-only rootfs, resource caps) | none |
| `frontend` | React + Vite + Tailwind + Leaflet UI served by nginx (`127.0.0.1:3000`) | web |
| `mysql` | MySQL 8.4 database + `mysql_data` volume | core |
| `redis` | Celery broker/cache | core |
| `mock-groq` (e2e override) | Deterministic Groq mock for offline tests/demos (`127.0.0.1:18080`) | outbound |
| `mock-google` (e2e override) | Local Google OAuth + Gmail API + watch/history simulator (`127.0.0.1:18081`) | outbound |

### Roles and access model

- **`admin`** = only the owner: admin workspace, global SOC dashboard/APIs (`/api/v1/soc/*`), feedback
  export and the "SOC view" toggle. Sign-in is Google-only in the UI; the Google account whose email
  matches `ADMIN_EMAIL` gets the `admin` role (all other Google users are `user`). Gmail connects
  through Google OAuth only.
- **`user`** = every customer: own mailbox, emails, reports, folders/actions, allowlist, compose/reply
  and trusted senders only. Cross-user email/report/action access returns 404; SOC/admin APIs return 403.
  The old `analyst` role is removed; migration converts legacy rows to `user`.
- Anonymous requests return 401. JWT never appears in a URL (Google callback redirects with a
  short-lived single-use exchange code).

### Data model (canonical ER + documented Phase 9 additions)

Canonical tables: `mail_account`, `analyst` (legacy table name; `analyst_id` is the user id), `email`,
`sender_geo`, `link`, `attachment`, `reference_page`, `threat_report`, `analysis_result`,
`explanation`, `feedback`. See [`db/schema.sql`](db/schema.sql), [`docs/03_database.md`](docs/03_database.md)
and the migrations in `backend/alembic/versions/`:

| Migration | Adds |
|---|---|
| `0001`–`0003` | initial canonical schema + `email.parse_error`, `link.is_domain_mismatch` |
| `0004_p9_ecosystem` | roles `admin`/`user` (analyst→user), `mail_account` owner + encrypted Gmail vault columns, `allowed_sender`, `mailbox_action_audit` |
| `0005_p9_google_identity` | `analyst.google_sub` unique link to Google account |
| `0006_p9_gmail_sync` | `email.gmail_message_id`/`gmail_thread_id`/`gmail_label_ids`/`folder`; `gmail_label` cache; `gmail_push_event` replay dedupe |
| `0007_p9_read_state` | `email.is_read`/`read_at` (unread counts, Inbox filters; local app state only) |
| `0008_p9_sent_mail` | `email.recipients` (To/Cc summary for direct-access Sent folder copies) |

Relations: account 1–N email; email 1–1 sender_geo/threat_report; email 1–N link/attachment; link N–1
reference_page; report 1–N analysis_result/feedback; report 1–0..1 explanation. Ownership is derived
through `email.account_id -> mail_account.owner_user_id`; admins/SOC have explicit global read scope.
Raw MIME lives on the `mail_store` volume; parsed text and metadata in MySQL. Tokens are
Fernet-encrypted; API/UI/logs never expose tokens or client secrets.

### Processing pipeline

```
Ingest (Gmail sync / .eml upload / IMAP / EML folder)
  -> Parse + extract links, attachments, auth headers, sender IP/geo
  -> Special Queue allowlist match?  --yes--> skipped verdicts, risk 0/low, Special Queue (no heavy AI)
  -> [ Text | Link | Image | Document ] independent analyzers
        Text: baseline TF-IDF or optional fine-tuned Laya; header auth/geo evidence
        Link: lexical/DNS/RDAP/TLS/redirect + sandboxed render + visual brand match + bounded agent
        Image: magic bytes, appended data, embedded payload signatures, metadata
        Document: PDF/Office static checks, YARA, EICAR, hash-only VirusTotal, no-network sandbox
  -> Risk score 0-100 (any failed module => INCOMPLETE, never safe)
  -> Persist report + module results
  -> Auto-route folder + approved Gmail label modify + audit:
        low -> AI-Verified | high/critical phishing -> AI-Quarantine
        high/critical spam-style -> Spam | medium/pending -> Inbox
  -> Successful compose/reply saves a read copy in the local Sent folder (To + editable subject)
  -> Reader: content first, collapsed Forensic Diagnosis X-Ray (score/category + logo),
     expandable plain-English findings + technical details; Explain on click (cached DeepSeek, Groq fallback)
```

### Consumer email ecosystem features

- **Google login/connect:** "Sign in with Google" button with PKCE S256 + single-use state; login also
  auto-connects Gmail; explicit `Connect Gmail with Google` for existing users; encrypted token vault;
  no Gmail password/raw-token fields anywhere; `POST /accounts` rejects Gmail raw creation.
- **Gmail sync & push:** full + incremental history sync (404/410 fallback), bounded retries,
  idempotent ingest, Pub/Sub webhook with shared-secret or OIDC JWT verification + messageId dedupe,
  watch creation/renewal, Sync now button.
- **Folders and labels:** Inbox, **Unverified** (two-phase sync holding folder), Sent, Special Queue,
  AI-Verified, AI-Quarantine, Spam, custom `AI-Folder-*`; diff-only `messages.modify`; failures audited
  and returned retryable 503 without DB change; no delete/trash endpoints anywhere. Gmail full sync
  ingests and parses the whole batch into **Unverified** first (newest mail visible immediately), then
  analyses messages one by one and auto-routes each finished report out of Unverified; a non-hiding
  progress bar shows live `x of y emails synced` / `a of n analysed` progress.
- **Unread / read & auto-sync:** bright UNREAD rows vs muted READ rows; sidebar unread numbers drop
  when a message is opened (or use Mark read / Mark unread; setting can disable auto-read on open);
  Inbox filters for read state, risk level, INCOMPLETE plus search. Gmail accounts auto-sync on load
  when stale (and every ~20 s while visible), the inbox auto-refreshes every 5 seconds, and manual
  Refresh, a pull-down swipe on a touchscreen or a downward trackpad/mouse overscroll at the top shows
  a smooth Gmail-style pull spinner (circular rotating sketch ring, held at least ~1.1 s so it never
  flashes or looks like an error/reset) while keeping existing rows visible.
- **Sent folder:** every successful compose/reply saves a read local copy in the sidebar **Sent**
  folder with `To:` recipients and the subject actually sent (including edited `Re:` subjects);
  Gmail messages carrying the `SENT` label are also synced into Sent as read/done history without
  analysis or auto-routing; sent copies are excluded from unread counts and open content-first
  without analysis pending cards. Full Gmail sync commits each message separately so large
  mailboxes appear progressively and never block compose/send.
- **Reader:** sanitized plain text only (never raw HTML), Gmail-like conversation threading (earlier
  sent/received messages shown above the current reply; local subject fallback for uploads),
  non-clickable link spans with anchor-mismatch marks, attachment metadata, **verified-safe inline
  images** (raster PNG/JPEG/GIF/WebP only; rendered only when the image analyzer verdict is clean in
  a complete report, fetched with JWT auth and revalidated bytes; SVG/unsafe/unanalysed images stay
  metadata-only and remote images never load), SPF/DKIM/DMARC + sender server location/Leaflet map
  (offline fallback), actions (Quarantine, Verify safe, Mark spam, Move to Inbox, Reply, Always allow
  sender/domain, Mark unread/read), feedback appears only on AI spam/quarantine mail. Explanation
  includes redacted, bounded context from earlier messages in the thread.
- **Compose / reply / send:** explicit confirmation checkbox, connected Gmail + `gmail.send`, per-user
  rate limit, plain-text HTML stripping, thread headers (`In-Reply-To`/`References`) + auto-filled but
  **editable** To and `Re:` subject, safe attachments (5 files, 2 MB each / 5 MB total), recipient
  suggestions from known senders/allowlist, audit every attempt, 502 on failure without fake success,
  no auto-send.
- **Settings (`#/settings`):** theme options (Gmail Contrast dark chrome + light mailbox, Sketch Paper,
  High Contrast), mark-read-on-open preference, privacy/account summary; stored in browser localStorage.
- **Special Queue allowlist:** per-user email/domain entries with normalization, duplicate 409, audit,
  exact/subdomain matching (never look-alikes), pre-inference trusted bypass into Special Queue, removal
  restores normal analysis for future mail, Trusted senders management page and read-only SOC oversight.
- **SOC dashboard (`#/soc`, admin only):** overview metrics, global threat queue with quarantine /
  verify / mark spam / move-to-inbox overrides and Open report drill-down; accounts/sync/watch health
  without secrets (watch active, sync error, encrypted tokens stored flag only); allowlist oversight;
  mailbox action audit with filters.
- **Offline simulator (no real Google):** mount `mock-google` + `mock-groq` with
  `docker compose -f docker-compose.yml -f docker-compose.e2e.yml ...`; see
  `docs/12_google_integration.md` and section 6 below.

## Tech stack

FastAPI (0.168) · SQLAlchemy 2.1 + Alembic · MySQL 8.4 · Celery 5.7 + Redis 7 · PyTorch/Laya optional
(default offline TF-IDF baseline) · Groq `openai/gpt-oss-*` (optional) · VirusTotal v3 hash-only
(optional) · MaxMind GeoLite2-City (LFS) · Playwright Chromium renderer + document sandbox · React 19 +
Vite 8 + Tailwind 3 + Leaflet · Docker Compose · GitHub Actions (backend, frontend, compose, e2e).

## Repository map

| Path | Purpose |
|---|---|
| `docs/` | Design docs `01`–`11`, [`docs/12_google_integration.md`](docs/12_google_integration.md) GCP/OAuth/Gmail/PubSub guide, diagrams, acceptance report, viva demo script, screenshots |
| `design/design.md` | Hand-drawn design system followed by the frontend |
| `db/schema.sql` | Canonical MySQL schema |
| `tasks/`, `AGENTS.md`, `TASKS.md`, `PROGRESS.md`, `DECISIONS.md` | Phase checklists and live project state |
| `backend/` | FastAPI app, Alembic migrations `0001`–`0008`, tests |
| `browser/`, `sandbox/` | Isolated render service and no-network document worker |
| `frontend/` | React UI, Vitest tests, Playwright e2e, `scripts/capture_screenshots.mjs` |
| `e2e/` | `mock_groq.py`, `mock_google.py` local test simulators |
| `ml/` | Dataset scripts, training, evaluation, model reports |
| `models/` | GeoLite2-City database via Git LFS + attribution/licence; optional local model weights |
| `samples/` | Synthetic `.eml` and analyzer fixtures (clean, spam, phishing, forged headers, XSS, etc.) |
| `scripts/verify_sandbox_isolation.py`, `scripts/merge_when_green.sh` | Sandbox runtime check and CI merge gate |

---

## Run with Docker — step by step

### 1. Prerequisites

- Docker Desktop / Docker Engine with Compose v2 and at least ~6 GB free RAM for the full stack.
- Git + Git LFS (for `models/GeoLite2-City.mmdb`).
- A terminal (PowerShell on Windows or Bash on macOS/Linux).

### 2. Clone and prepare `.env`

```bash
git clone <repository-url>
cd ai-email-threat-detection
git lfs install
git lfs pull
cp .env.example .env          # PowerShell: Copy-Item .env.example .env
```

Generate local secrets and edit `.env`:

```bash
# any of these works; use the output in .env
python -c "import secrets; print(secrets.token_urlsafe(48))"          # JWT_SECRET
python -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"  # FERNET_KEY
```

Minimum `.env` values:

```env
MYSQL_DATABASE=threatdb
MYSQL_USER=threat
MYSQL_PASSWORD=change-me
MYSQL_ROOT_PASSWORD=change-me-too
DATABASE_URL=mysql+pymysql://threat:change-me@mysql:3306/threatdb
REDIS_URL=redis://redis:6379/0
JWT_SECRET=<generated>
FERNET_KEY=<generated>
ADMIN_EMAIL=owner@example.com
ADMIN_PASSWORD=<strong owner password>
DEMO_ANALYST_EMAIL=analyst@aetd.local
DEMO_ANALYST_PASSWORD=analyst-demo-password
```

Optional keys (all optional for the offline demo; missing checks show unavailable/INCOMPLETE, never
safe): `DEEPSEEK_API_KEY` (DeepSeek via TokenRouter primary), `GROQ_API_KEY` (fallback), `VIRUSTOTAL_API_KEY`, `TEXT_MODEL_BACKEND=laya` + Laya runtime, Google OAuth
settings (`GOOGLE_*`, `GMAIL_*`; see `docs/12_google_integration.md`). Never commit `.env`.

### 3. Start the full stack

```bash
docker compose up --build -d --wait
docker compose ps
curl http://127.0.0.1:8000/health
```

The `api` container runs `alembic upgrade head` and `python -m app.db.seed` automatically, so MySQL is
migrated to `0008_p9_sent_mail` and the owner admin account is seeded from `ADMIN_EMAIL`/`ADMIN_PASSWORD`.

Optional offline demo data (5 synthetic samples + demo customer; safe to re-run):

```bash
docker compose exec -T api python -m app.demo
# or: make demo   (starts the stack, then runs the demo seed)
```

### 4. Open the app

- UI: <http://127.0.0.1:3000>
- API docs: <http://127.0.0.1:8000/docs>
- Login options:
  - **Sign in with Google** (real Google after step 5, or the simulator in step 6)
  - Sign in with your Google account (the configured `ADMIN_EMAIL` account receives admin/SOC access).
  The login page has no email/password form; the backend `/api/v1/auth/login` remains only for automated
  tests/e2e tooling.
- Consumer flow: Inbox filters/search → open a message (content first, Forensic Diagnosis collapsed;
  click View report) → Reply/Compose with attachments and suggestions → Always allow sender/domain →
  Quarantine/Mark spam → Trusted senders → Settings theme/preferences → sidebar **Analyse custom mail**
  for `.eml` uploads.
- Admin flow: sign in with the owner account → **SOC view** toggle in the header for the global
  dashboard; **Admin** opens accounts/reference pages/system status.

### 5. Connect real Google (Gmail API + OAuth + Pub/Sub)

Follow the full guide in [`docs/12_google_integration.md`](docs/12_google_integration.md). In short:
enable Gmail API, configure OAuth consent screen with the six scopes (`openid email profile` +
`gmail.modify`, `gmail.labels`, `gmail.send`), create a Web OAuth client with redirect URI
`http://127.0.0.1:3000/api/v1/auth/google/callback`, put `GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET` in
`.env`, and optionally configure a Pub/Sub topic + push subscription (`GMAIL_PUBSUB_*`). Restart:

```bash
docker compose up -d --wait api worker beat
```

The login page calls `GET /api/v1/auth/google/status`; the Google button is enabled once configured.
Without Google credentials everything else remains usable offline (`.eml` upload, demo data, mock).

### 6. Offline simulator + e2e (no real Google/Groq)

```bash
docker compose -f docker-compose.yml -f docker-compose.e2e.yml up -d --build --wait \
  mysql redis api worker beat frontend mock-groq mock-google
cd frontend && npx playwright test
```

`docker-compose.e2e.yml` overrides Google/Gmail/Groq URLs for `api`, `worker`, `beat`:
mock Google UI at <http://127.0.0.1:18081> (test user `e2e.customer@example.test`, synthetic clean/
phishing/spam messages), mock Groq at `127.0.0.1:18080`. Playwright covers upload/reader/XSS, admin SOC
toggle, and Google mock sign-in → Gmail sync → auto-routing → collapsed Forensic Diagnosis → allow
sender → quarantine → reply/compose with attachment → unread filters → Settings theme → SOC audit.
Full e2e setup details and troubleshooting are in `docs/12_google_integration.md`.

Useful Docker commands:

```bash
docker compose logs -f api worker    # logs (never log secrets)
docker compose down                   # stop containers, keep data volumes
docker compose run --rm api pytest    # backend tests in container
make test                             # backend pytest + frontend vitest
make lint                             # ruff/format/mypy + eslint/typecheck
```

> Data volumes: `mysql_data`, `mail_store`, `jobs`. Removing them erases local demo data; only do that
> on a disposable local deployment.

---

## Run without Docker — step by step

Use this when Docker is unavailable. You need MySQL 8, Redis 7, Python 3.12, and Node 20+ (Node 24 is
used in CI). The isolated `browser` renderer and `sandbox` worker are Docker-only; without them the
link renderer/document sandbox checks report unavailable/INCOMPLETE (never safe) while text/link
lexical/image/document static checks and the full consumer flow still work.

### 1. MySQL database

Create the database/user (adjust password to match `.env`):

```sql
CREATE DATABASE threatdb CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
CREATE USER 'threat'@'localhost' IDENTIFIED BY 'change-me';
GRANT ALL PRIVILEGES ON threatdb.* TO 'threat'@'localhost';
FLUSH PRIVILEGES;
```

### 2. Redis

Install/start Redis 7 and make sure it listens on `127.0.0.1:6379` (e.g. `redis-server` on
macOS/Linux, Memurai/Redis via WSL on Windows).

### 3. `.env` for local processes (hostnames change)

Copy `.env.example` to `.env` at the repository root and set host-local values:

```env
MYSQL_DATABASE=threatdb
MYSQL_USER=threat
MYSQL_PASSWORD=change-me
MYSQL_ROOT_PASSWORD=change-me-too
DATABASE_URL=mysql+pymysql://threat:change-me@127.0.0.1:3306/threatdb
REDIS_URL=redis://127.0.0.1:6379/0
JWT_SECRET=<generated>
FERNET_KEY=<generated>
ADMIN_EMAIL=owner@example.com
ADMIN_PASSWORD=<strong owner password>
GEOIP_DB_PATH=models/GeoLite2-City.mmdb
MAIL_STORE_DIR=./data/mail
SANDBOX_JOBS_DIR=./data/jobs
SANDBOX_ENABLED=false
BROWSER_SERVICE_URL=http://127.0.0.1:8100
LIVE_LINK_RENDERING=false
TEXT_MODEL_BACKEND=baseline
```

Google redirect URI for dev server on port 5173 is
`http://127.0.0.1:5173/api/v1/auth/google/callback` with `FRONTEND_BASE_URL=http://127.0.0.1:5173`
(Vite proxies `/api` to the backend). If using real Google credentials locally, add that redirect URI in
Google Cloud Console; otherwise use the simulator (mock Google sign-in).

### 4. Backend (run commands from the repository root)

PowerShell:

```powershell
python -m venv backend\.venv
backend\.venv\Scripts\pip.exe install -r backend\requirements-dev.txt
$env:PYTHONPATH = "backend"

# Migrate + seed owner admin (and optional demo data)
backend\.venv\Scripts\python.exe -m alembic -c backend\alembic.ini upgrade head
backend\.venv\Scripts\python.exe -m app.db.seed
backend\.venv\Scripts\python.exe -m app.demo        # optional synthetic demo customer + samples

# Terminals 1/2/3 (keep PYTHONPATH=backend in each)
backend\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
backend\.venv\Scripts\python.exe -m celery -A app.workers.celery_app worker -l info
backend\.venv\Scripts\python.exe -m celery -A app.workers.celery_app beat -s .celerybeat-schedule -l info
```

macOS/Linux:

```bash
python3 -m venv backend/.venv
backend/.venv/bin/pip install -r backend/requirements-dev.txt
export PYTHONPATH=backend

backend/.venv/bin/python -m alembic -c backend/alembic.ini upgrade head
backend/.venv/bin/python -m app.db.seed
backend/.venv/bin/python -m app.demo   # optional

backend/.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
backend/.venv/bin/python -m celery -A app.workers.celery_app worker -l info
backend/.venv/bin/python -m celery -A app.workers.celery_app beat -s .celerybeat-schedule -l info
```

Check: `curl http://127.0.0.1:8000/health` (database/redis should report `ok`).

Optional Laya backend: `pip install -r backend/requirements-laya.txt`, set
`TEXT_MODEL_BACKEND=laya` and `TEXT_MODEL_PATH=<local checkpoint or HF id>`; otherwise the bundled
TF-IDF baseline works offline.

### 5. Frontend

```bash
cd frontend
npm ci
npm run dev
```

Open <http://127.0.0.1:5173>. Vite proxies `/api` and `/health` to `http://127.0.0.1:8000`.

### 6. Google simulator without Docker (optional)

Run the mock Google server in a separate terminal and point backend env vars at it:

```bash
MOCK_GOOGLE_PORT=18081 python e2e/mock_google.py
# backend/.env or shell:
# GOOGLE_CLIENT_ID=e2e-google-client-id
# GOOGLE_CLIENT_SECRET=e2e-google-client-secret
# GOOGLE_REDIRECT_URI=http://127.0.0.1:5173/api/v1/auth/google/callback
# GOOGLE_AUTH_URI=http://127.0.0.1:18081/o/oauth2/v2/auth
# GOOGLE_TOKEN_URI=http://127.0.0.1:18081/token
# GOOGLE_USERINFO_URI=http://127.0.0.1:18081/userinfo
# GOOGLE_REVOKE_URI=http://127.0.0.1:18081/revoke
# GMAIL_API_BASE_URL=http://127.0.0.1:18081/gmail/v1
```

If the redirect URI port differs, the simulator accepts loopback `127.0.0.1:3000` / `localhost:3000`
callbacks by default; for 5173 either update `MOCK_GOOGLE_REDIRECT_URI`/allowed prefixes or use the
Docker frontend profile.

### 7. Run tests without Docker

```bash
# Backend (from repository root with backend on PYTHONPATH; DB tests need DATABASE_URL + MySQL)
cd backend && .\.venv\Scripts\python.exe -m ruff check app tests alembic
.\.venv\Scripts\python.exe -m mypy app
.\.venv\Scripts\python.exe -m pytest -q -p no:warnings

# Frontend
cd ../frontend
npm run lint && npm run typecheck && npx vitest run && npm run build
```

Playwright e2e expects the full stack (Docker compose e2e or the manual local services with matching
env/ports); CI is the authoritative e2e run.

---

## Security & privacy highlights

- **Gmail policy:** OAuth scopes are only identity + `gmail.modify`, `gmail.labels`, `gmail.send` used
  strictly for user-permitted actions (AI labels, quarantine/priority, mark spam, explicit reply/send).
  Permanent delete/trash and background/auto-sending are absent from code and UI. Legacy IMAP/EML
  connectors are read-only.
- **Secrets:** OAuth tokens Fernet-encrypted at rest; API/UI/logs expose only metadata (connected flag,
  address, sync/watch status); `.env` gitignored; no real Gmail credentials/tokens in repo or simulator.
- **Content safety:** email HTML is never rendered (`dangerouslySetInnerHTML`/`.innerHTML` forbidden and
  tested); bodies are server-sanitized plain text; links are non-clickable spans; XSS fixtures stay inert.
- **Failure honesty:** any failed analyzer makes the report **INCOMPLETE**; UI says "NOT fully verified"
  and never calls it safe; mailbox action failure leaves local state unchanged and returns retryable 503.
- **Tenant isolation:** regular users cannot read/mark/action another user's mail/reports; SOC/admin
  endpoints are admin-only; SOC account health never returns token material.
- **Sandbox note (honest limitation):** the document sandbox container is no-network with no Docker
  socket, non-root, read-only rootfs, `cap_drop: ALL`, `no-new-privileges`, memory/pids/CPU limits and
  timeouts; because containers on the same host share the kernel, this is strong process isolation but
  not a separate VM/hardware boundary. Untrusted attachments are never executed on the host.

## Model card & limitations

- **Text:** offline TF-IDF baseline (`backend/app/analyzers/artifacts/text_baseline.joblib`) works in
  Docker/CI; optional fine-tuned Laya adapter with public Kaggle model
  <https://www.kaggle.com/models/vssksainarayana/laya-email-threat-classifier> and demo notebook
  <https://www.kaggle.com/code/vssksainarayana/aetd-laya-email-threat-classifier-demo>. Evaluation and
  held-out metrics are in `ml/reports/`; the dataset scripts enforce train/held-out separation.
- **Limitations:** full honest list in [`docs/13_limitations.md`](docs/13_limitations.md) — Gmail-provided
  mail often hides the true sender IP (location shows unavailable); headers can be forged; brand visual
  matching needs a reference page/screenshot; live Google/PubSub and VirusTotal need owner keys; read
  state is local (Gmail UNREAD unchanged); no permanent delete or automatic send; public app Gmail
  addresses are personal email content — keep `.env` and volumes private.
- **Mixed-set end-to-end evaluation:** 57 deterministic synthetic fixtures (`ml/fixtures/mixed/`)
  through the real offline parser → four analyzers → `RiskScorer` path
  (`python -m ml.eval.evaluate_e2e` → `ml/reports/e2e_eval.{json,md}`): flagged accuracy/precision/
  recall/F1 1.0, FPR 0.0 (24 benign / 33 threat), severity expectations 57/57, 0 INCOMPLETE;
  high-risk quarantine band precision 1.0 / recall 0.6364. Calibration added a benign transactional
  acknowledgement cap, image extension-mismatch weight 0.6, and high-confidence credential-phishing /
  malicious-attachment overrides at floor 65; see `ml/reports/model_card.md`.
- **VirusTotal live check (2026-12-24):** local key verified with EICAR SHA-256 lookup
  (`status=analyzed`, 66 malicious engines, reputation 3809); hash-only lookup, no file upload, key
  never committed. CI/offline tests stay offline.
- **Offline simulator:** synthetic sample emails only; resets on container restart or `POST /__sim/reset`.

## Detailed documentation

- [`docs/01_context.md`](docs/01_context.md) – problem, objectives, scope
- [`docs/02_architecture.md`](docs/02_architecture.md) – architecture and failure rules
- [`docs/03_database.md`](docs/03_database.md) – canonical schema + Phase 9 additions/migrations
- [`docs/04_modules.md`](docs/04_modules.md) – analyzers, scoring, routing, explainer
- [`docs/05_api.md`](docs/05_api.md) – REST API + UI routes/flows
- [`docs/07_security.md`](docs/07_security.md) – security policy and invariants
- [`docs/08_docker.md`](docs/08_docker.md) – container/network/volume design
- [`docs/10_acceptance_criteria.md`](docs/10_acceptance_criteria.md) – A1–A26 acceptance checklist
- [`docs/11_testing.md`](docs/11_testing.md) – test strategy and offline e2e
- [`docs/12_google_integration.md`](docs/12_google_integration.md) – GCP OAuth/Gmail/PubSub setup, scopes,
  privacy/retention/disconnect, limitations and viva demo script
- [`docs/13_limitations.md`](docs/13_limitations.md) – consolidated honest limitations and verification scope
- [`docs/diagrams/`](docs/diagrams/) – current architecture, ER, DFD, UML, activity diagrams (all in gallery above)
- [`ml/reports/model_card.md`](ml/reports/model_card.md) – text model card; [`ml/reports/e2e_eval.md`](ml/reports/e2e_eval.md) – mixed-set evaluation
- [`design/design.md`](design/design.md) – sketch design system
- [`ml/README.md`](ml/README.md) – dataset/fine-tune/evaluation instructions

Every change lands through a branch, PR with green CI, and squash merge. CI required checks: backend
(ruff/format/mypy/pytest DB + coverage ≥70%), frontend (lint/typecheck/vitest/build), compose
(config/build/sandbox isolation), e2e (Playwright with mock Google/Groq + offline demo).
