# Viva demo script (offline, repeatable)

This script runs with **no mailbox and no paid/live keys**. The demo forces the deterministic offline path
(Groq, VirusTotal, live link checks, browser rendering and sandbox disabled).

## 1. One-time setup

```bash
git clone https://github.com/1919-14/ai-email-threat-detection.git
cd ai-email-threat-detection
git lfs install && git lfs pull   # fetches models/GeoLite2-City.mmdb (~50 MB)
cp .env.example .env
```

Edit `.env` minimally for the offline demo:

- `JWT_SECRET` - any long random string
- `FERNET_KEY` - generate with `python -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"`
- `ADMIN_EMAIL` - your Google account email; signing in with Google using this account gives the admin/SOC role
- `ADMIN_PASSWORD` - only used by internal seed / automated tests (`/api/v1/auth/login`), not shown in the login UI
- `DEMO_ANALYST_EMAIL` / `DEMO_ANALYST_PASSWORD` - demo seed defaults (internal tests/tooling; the UI login is Google-only)
- API keys stay empty for the offline demo.

## 2. Start and seed the demo

```bash
make demo
```

`make demo` runs `docker compose up -d --build --wait` and then `python -m app.demo` in the api
container. The script is idempotent and prints a `DEMO_OK {...}` summary. Expected output includes:

```
Demo analyst: analyst@aetd.local
Demo mailbox account #1
Demo reference page #1
Seeded samples: clean.eml, spam.eml, phishing-text.eml, forged-headers.eml, xss.eml
Reports: 5 (all complete: True)
DEMO_OK {"reports_complete": true, "total_reports": 5, ...}
```

Check services and API:

```bash
docker compose ps
curl http://127.0.0.1:8000/health
curl http://127.0.0.1:3000/api/v1/health
```

Open the dashboard at <http://127.0.0.1:3000>.

## 3. What to click (viva walkthrough)

1. **Sign in with Google** using the configured `ADMIN_EMAIL` account (admin/SOC) or any other Google
   account (regular user). For offline runs use the mock Google simulator; the login page has no
   email/password form.
2. **Reports list** shows the five seeded emails newest first, with sticky-note risk badges
   (clean = low, spam = medium, phishing/forged-headers = critical). Use the level filter pills to
   demonstrate filtering; click **Refresh** to reload.
3. **Open "URGENT: Your account will be suspended within 24 hours"** (`samples/phishing-text.eml`):
   - organic score circle (critical, around 88-90), no INCOMPLETE banner;
   - four analyzer cards (text / link / image / document) with severity chips and evidence codes
     (e.g. `text_credential_request`, `link_brand_lookalike`, `link_domain_mismatch`);
   - plain-text email body (never raw HTML) and non-clickable suspicious links with anchor-mismatch tags;
   - sending-server location card (geolocation from GeoLite2 when available; "sending server
     location" caption; Leaflet map with offline fallback; SPF/DKIM/DMARC chips);
   - click **Explain this report**: with no Groq key the deterministic template explanation is saved
     and shown on the post-it note (`model template-fallback`); click **Explain again (saved copy)**
     and note `Saved explanation reused (no new AI call)`;
   - choose a feedback label (e.g. **False positive**), add a short comment, click **Save feedback** and
     show the green confirmation.
4. **Open the XSS fixture** (`samples/xss.eml`): hostile `<script>`, `<img onerror>` and
   `javascript:` strings appear only as literal text - no dialog, no script execution, no clickable
   links.
5. **Admin workspace** (sign in as `ADMIN_EMAIL` from `.env`; only `admin` sees the **Admin** nav link):
   - **Accounts**: see the seeded `demo-mailbox@aetd.local` EML account; add an account (secret is
     encrypted and never shown again); click **Sync now** to queue a read-only sync;
   - **Reference pages**: see the seeded **Demo Bank** page with a saved synthetic screenshot; add another
     brand (screenshot capture requires the browser service; a 502 error is shown if unavailable);
   - **System status**: overall status, version, account count, last sync and dependency states
     (database/redis).
6. **Feedback export** (optional terminal demo): log in via `/api/v1/auth/login` to get a bearer token
   and call `GET /api/v1/feedback/export?format=csv` (or `?format=json`).

## 4. Numbers and facts to quote

- Text model (A5: F1 >= 0.95, FPR <= 0.03 on held-out test):
  - TF-IDF baseline (`tfidf-logreg-v1`, default, offline): test F1 **0.9844** / FPR **0.0067** on
    committed splits; re-scored on rebuilt split F1 **0.9932** / FPR **0.0067**.
  - Laya stock 0.6.0: F1 0.9061 / FPR 0.0633 (does **not** meet A5).
  - Fine-tuned `laya-email-ft-v1` (threshold 0.88): test accuracy 0.9767, precision 0.9652, recall 0.9708,
    F1 **0.9680**, FPR **0.0200**, ROC-AUC 0.9985 (meets A5). Published publicly on Kaggle Models:
    <https://www.kaggle.com/models/vssksainarayana/laya-email-threat-classifier/PyTorch/laya-email-ft-v1>
    (Apache 2.0) with demo notebook
    <https://www.kaggle.com/code/vssksainarayana/aetd-laya-email-threat-classifier-demo>.
- Link fixtures (64 labelled URLs, local only): precision 1.0, recall 1.0, F1 1.0, FPR 0.0; brand clones 10/10.
- Images/documents: appended data, fake extension, embedded archive, metadata payload, PDF JavaScript
  (including compressed streams), macro project, EICAR/YARA and VirusTotal hash-only lookup tested offline.
- Mixed-set end-to-end evaluation (`python -m ml.eval.evaluate_e2e`, 57 synthetic fixtures, offline):
  flagged accuracy/precision/recall/F1 **1.0**, FPR **0.0** (24 benign / 33 threat), severity
  expectations **57/57**, 0 INCOMPLETE; high-risk quarantine band precision **1.0** / recall
  **0.6364**. See `ml/reports/e2e_eval.md` and `ml/reports/model_card.md`.
- Performance (A15, CPU offline): cold clean email **1,736.9 ms** (including baseline model load), other
  samples **7.8-11.8 ms** - all far below the 30 s limit (`ml/reports/performance.json`). Latest
  mixed-set latency: mean 50.5 ms, max 2,158.6 ms (cold model load), all ≤ 30 s.
- Security (A14): SSRF blocks private/metadata/redirect targets; RBAC; XSS sanitised + e2e inert fixture;
  secret redaction; zip-bomb rejection; prompt-injection containment; strict API/nginx security headers;
  sandbox has no network (static compose assertions + CI runtime container probe).
- VirusTotal live check (2026-12-24): local key verified with EICAR SHA-256 lookup
  (`status=analyzed`, 66 malicious engines, reputation 3809); hash-only lookup, no upload; key never
  logged/committed. Offline tests and the demo stay keyless.
- Tests: backend pytest (MySQL in CI) + coverage ≥70% + frontend Vitest + Playwright e2e flow +
  compose build; latest consumer/UX updates add pull-to-refresh tests (wheel/touch, minimum spinner
  hold) in `frontend/src/pages/MailInboxPage.test.tsx`.

## 5. Honest limitations to mention

- Text corpora are English-only and historical (SpamAssassin 2002-2005, Nazario 2005-era, Enron 1999-2002).
- Laya + PyTorch are optional (checkpoint ~0.85 GB); default Docker stays on the bundled TF-IDF baseline.
- Link evaluation is a deliberately small synthetic local fixture set; live DNS/RDAP/TLS/rendering is off by
  default because visiting a phishing site can alert the attacker.
- GeoLite2 estimates the **sending server location** from forgeable headers, not the person's location.
- Mixed-set fixtures are synthetic and deterministic (offline path) and are not a substitute for a
  real-mailbox evaluation; document/detection blind spots remain (see `docs/13_limitations.md`).
- The sandbox is containment for a student prototype (containers share the host kernel), **not a safe
  malware lab**; attachments are only parsed statically, never executed.
- VirusTotal "unknown hash" is not treated as clean; without a key the lookup degrades gracefully.
- Offline demo explanations use the deterministic template fallback when Groq is unavailable.

## 6. Optional live mode (when keys are available)

| Capability | Environment variables | Notes |
|---|---|---|
| Groq explanation + link agent | `GROQ_API_KEY`, optional `GROQ_API_BASE_URL`, `GROQ_MODEL_EXPLAIN`, `GROQ_MODEL_AGENT` | On-demand only; 429/timeouts fall back safely |
| VirusTotal hash lookup | `VIRUSTOTAL_API_KEY` | Hash-only GET, never uploads; 4/min, 500/day, cached |
| GeoLite2 geolocation | `GEOIP_DB_PATH` (bundled LFS `models/GeoLite2-City.mmdb`) | Refresh periodically under MaxMind EULA |
| Live link fast checks / rendering | `LINK_FAST_CHECKS_LIVE=true`, `LIVE_LINK_RENDERING=true` | Uses outbound network/browser service; off by default |
| Gmail API | `GMAIL_CLIENT_ID`, `GMAIL_CLIENT_SECRET`, mailbox OAuth | Phase 9 ecosystem adds Google OAuth + Gmail labels/routing |
| IMAP | `IMAP_HOST`, `IMAP_PORT`, `IMAP_USER`, `IMAP_PASSWORD` (stored encrypted per account) | Read-only sync |
| Laya fine-tuned model | `TEXT_MODEL_BACKEND=laya`, `TEXT_MODEL_PATH=/models/laya-email-finetuned`, `TEXT_MODEL_THRESHOLD=0.88`, `TEXT_MODEL_VERSION=laya-email-ft-v1` | Install `backend/requirements-laya.txt`; model on Kaggle Models |

## 7. Troubleshooting

- `git lfs pull` missing -> geolocation shows "availability unavailable" but reports still complete.
- Port 3306 occupied locally -> the default compose publishes no MySQL/Redis host ports; use the stack as-is.
- `make demo` login fails after changing `DEMO_ANALYST_PASSWORD` -> the demo script only creates the user on
  first seed; delete the demo analyst row or use the new email to recreate deterministically.
- `make down` stops the stack; data stays in named volumes.
