# Google OAuth, Gmail API and Pub/Sub setup (Phase 9)

This guide covers:

1. Running the complete consumer flow offline with the bundled mock Google simulator.
2. Connecting a real Google account (Gmail API + OAuth + Pub/Sub push).
3. Scopes, privacy/minimisation, retention/disconnect behaviour and limitations.
4. A viva/demo script.

No real client secret, refresh token or mailbox content belongs in this repository. `.env` is
gitignored; commit only `.env.example` placeholders.

---

## 1. Architecture and data flow

```
Browser / MailSketch UI
   |  1) "Sign in with Google" -> GET /api/v1/auth/google/start (302, PKCE S256 + single-use state)
   |  2) Google consent -> GET /api/v1/auth/google/callback?code&state
   |       server exchanges code -> userinfo -> local user (role user) + encrypted Gmail tokens
   |       -> redirects SPA #/oauth?code=<single-use exchange code>&next=/inbox
   |  3) SPA POST /api/v1/auth/google/exchange -> JWT (no JWT ever placed in a URL)
   |
   |  Sidebar "Connect Gmail with Google" (existing/local user) -> POST /api/v1/gmail/connect
   |       -> same OAuth callback with purpose=connect -> Gmail account linked + watch (if topic set)
   |
   |  4) Sync: Sync now button -> POST /api/v1/gmail/accounts/{id}/sync -> Celery sync task
   |       GmailApiClient (read/list/get raw/history) -> ingest -> parse -> four analyzers -> score
   |       -> auto-route folders + Gmail label modify (approved actions only) + audit
   |  5) Google Pub/Sub push -> POST /api/v1/gmail/pubsub -> verify secret or OIDC JWT -> dedupe
   |       -> enqueue incremental history sync
   |  6) Explicit user actions only: quarantine/verify/mark-spam/move, reply/compose/send,
   |       always-allow sender/domain, read/unread (local), settings themes (localStorage)
   |
   +-- SOC view (#/soc, admin only): global metrics, threat queue + overrides, allowlist oversight,
       account/sync/watch health, mailbox action audit
```

Key storage/schema additions (see `docs/03_database.md`):

- `analyst.google_sub` links a verified Google subject to a user; roles are `admin` (owner/SOC) and
  `user` (customers; old `analyst` role migrates to `user`).
- `mail_account`: per-user ownership (`owner_user_id`), `gmail_account_id`, encrypted access/refresh
  tokens, `granted_scopes`, token/watch expiry, `history_cursor`, `sync_status`, `last_error`.
- `email`: Gmail message/thread/label ids, `folder` (`inbox`, `special_queue`, `verified`,
  `quarantine`, `spam`, `custom:AI-Folder-*`), `is_read`/`read_at` (local unread counts).
- `allowed_sender` per-user Special Queue allowlist; `mailbox_action_audit` audit trail of every
  mailbox, allowlist, OAuth connect/disconnect, routing and send action.
- `gmail_label` cache and `gmail_push_event` replay dedupe; `oauth_state` single-use state/PKCE rows.

### Auto-routing (AI + user actions)

| Signal / action | Destination folder | Gmail labels |
|---|---|---|
| Trusted allowlist match (before analyzers) | Special Queue (`special_queue`) | `Special-Queue` + `INBOX` | |
| High/critical spam-style report (financial lure + urgency/threat, or Laya spam category) | Spam (`spam`) | `SPAM` + `AI-Quarantine` | |
| High/critical phishing/credential/look-alike report | AI-Quarantine (`quarantine`) | `AI-Quarantine` (critical also `SPAM`) | |
| Low risk complete report | AI-Verified (`verified`) | `AI-Verified` + `INBOX` | |
| Medium risk / pending | Inbox (`inbox`) | unchanged | |
| User marks spam | Spam (`spam`) | `SPAM` + `AI-Quarantine` | |
| User moves / quarantines / verifies | chosen folder | diff-only `messages.modify` | |

Every Gmail label modify is diff-only (no-op skips the API call), failures are audited and return
retryable 503 without changing the local folder/DB, and Gmail delete/trash endpoints do not exist
anywhere in the client.

---

## 2. Run offline with the simulator (recommended for tests/demo)

The simulator (`e2e/mock_google.py`) implements Google OAuth authorize/token/userinfo/revoke
(with PKCE verification and single-use codes), Gmail profile/messages/labels/create/modify/send/watch/
stop/history and synthetic sample messages from `samples/`. It never contacts Google and has no
delete/trash endpoints.

```bash
cp .env.example .env
# set JWT_SECRET/FERNET_KEY/ADMIN_* as in README quick start
docker compose -f docker-compose.yml -f docker-compose.e2e.yml up -d --build --wait \
  mysql redis api worker beat frontend mock-groq mock-google
```

`docker-compose.e2e.yml` overrides the Google/Gmail URLs for `api`, `worker` and `beat`:

- Browser authorize page: `http://127.0.0.1:18081/o/oauth2/v2/auth` (host-published)
- Server-to-server token/userinfo/Gmail API: `http://mock-google:8000/...`
- Redirect URI: `http://127.0.0.1:3000/api/v1/auth/google/callback`
- Test user: `e2e.customer@example.test` (sub `e2e-google-sub-1`)
- Seeded inbox: clean (`Project sync notes - Friday`), phishing and spam samples.

Open `http://127.0.0.1:3000`, click **Sign in with Google**, click **Allow access** on the mock
consent page, then **Sync now** in the sidebar. Run the Playwright suite:

```bash
cd frontend
npx playwright test
```

Simulator inspection endpoints: `GET /health`, `GET /__sim/state` (send count, modify count, stats),
`POST /__sim/reset` (resets in-memory state).

---

## 3. Real Google Cloud setup

You need a Google Cloud project where you can enable APIs and create an OAuth client and Pub/Sub
resources.

### 3.1 Enable the Gmail API

1. Open Google Cloud Console -> **APIs & Services -> Library**.
2. Search for **Gmail API** and click **Enable**.

### 3.2 OAuth consent screen

1. **APIs & Services -> OAuth consent screen** (Google Auth Platform).
2. Choose **External** for customer accounts (or Internal for a Workspace-only demo).
3. App name: `MailSketch` (or your project name), support email, developer contact.
4. Add scopes (see section 6 for justification):
   - `openid`
   - `email`
   - `profile`
   - `https://www.googleapis.com/auth/gmail.modify`
   - `https://www.googleapis.com/auth/gmail.labels`
   - `https://www.googleapis.com/auth/gmail.send`
5. While the app is in **Testing**, add your test Google accounts under **Test users** (up to 100).
6. Publish later if needed; for a college demo Testing mode with explicit test users is enough.

### 3.3 OAuth 2.0 client

1. **APIs & Services -> Credentials -> Create credentials -> OAuth client ID**.
2. Application type: **Web application**.
3. Authorized redirect URI (exact match):
   - Local Docker: `http://127.0.0.1:3000/api/v1/auth/google/callback`
   - Production: `https://<your-domain>/api/v1/auth/google/callback`
4. Copy the Client ID and Client secret into `.env` **on the server only**:

```env
GOOGLE_CLIENT_ID=your-client-id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=your-client-secret
GOOGLE_REDIRECT_URI=http://127.0.0.1:3000/api/v1/auth/google/callback
FRONTEND_BASE_URL=http://127.0.0.1:3000
GOOGLE_OAUTH_SCOPES=openid email profile https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/gmail.labels https://www.googleapis.com/auth/gmail.send
```

Never put the client secret or tokens in frontend code, URLs, logs or screenshots. The UI shows
only the connected Gmail address; all token values stay encrypted in `mail_account`.

### 3.4 Pub/Sub topic and push subscription (optional for polling-only demo)

Real-time Gmail push is optional; the **Sync now** button and scheduled beat sync work without it.
For push delivery:

1. Enable the **Cloud Pub/Sub API**.
2. Create topic `gmail-push` (e.g. `projects/<project-id>/topics/gmail-push`).
3. Grant the Gmail service account `gmail-api-push@system.gserviceaccount.com` the **Pub/Sub
   Publisher** role on that topic:
   ```bash
   gcloud pubsub topics add-iam-policy-binding gmail-push \
     --member="serviceAccount:gmail-api-push@system.gserviceaccount.com" \
     --role="roles/pubsub.publisher"
   ```
4. Create a **push subscription** to `https://<public-host>/api/v1/gmail/pubsub` (Google requires
   HTTPS for push). Authentication options supported by `app/gmail/pubsub.py`:
   - **Shared secret (simplest):** subscription URL
     `https://<public-host>/api/v1/gmail/pubsub?secret=<long-random-secret>` and set
     `GMAIL_PUBSUB_SHARED_SECRET=<same secret>`; or header `X-Pubsub-Secret`.
   - **OIDC JWT (recommended):** configure push subscription with a service account
     (`--push-auth-service-account=...`), set `GMAIL_PUBSUB_AUDIENCE` to the endpoint URL (or expected
     audience) and optionally `GMAIL_PUBSUB_SERVICE_ACCOUNT_EMAIL` to pin the service account email.
     The verifier checks Google JWKS (`GOOGLE_JWKS_URI`) with bounded timeout.
5. Set:
   ```env
   GMAIL_PUBSUB_TOPIC=projects/<project-id>/topics/gmail-push
   GMAIL_PUBSUB_SHARED_SECRET=<long-random-secret>
   # or
   GMAIL_PUBSUB_AUDIENCE=https://<public-host>/api/v1/gmail/pubsub
   GMAIL_PUBSUB_SERVICE_ACCOUNT_EMAIL=<push-service-account>@<project>.iam.gserviceaccount.com
   ```
6. When a user signs in/connects and the topic is configured, the callback calls Gmail `watch`.
   Celery beat renews watches before `watch_expires_at` (`GMAIL_WATCH_RENEW_BEFORE_HOURS`, default 24).
   Push notifications are deduped by `messageId` and enqueue incremental history sync; history
   `404/410` falls back to full sync.

For local/real OAuth testing without a public HTTPS endpoint, use the simulator or a tunnel such as
Cloudflare Tunnel/ngrok and update the redirect URI + `FRONTEND_BASE_URL` + `GOOGLE_REDIRECT_URI`.

### 3.5 Real credentials checklist

- [ ] Gmail API enabled
- [ ] OAuth consent screen configured with the six scopes + test users
- [ ] Web OAuth client with exact redirect URI
- [ ] `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` in server `.env`
- [ ] `ADMIN_EMAIL` set to the owner's Google email; that account gets role `admin` on Google sign-in (all other users get `user`)
- [ ] `JWT_SECRET`, `FERNET_KEY` set (tokens encrypted at rest require stable `FERNET_KEY`)
- [ ] Optional Pub/Sub topic/subscription + shared secret or OIDC audience
- [ ] `docker compose up -d --build --wait` and open `http://127.0.0.1:3000`
- [ ] Login page shows **Sign in with Google** enabled (server readiness probe
      `GET /api/v1/auth/google/status` returns `{"configured": true}`)

---

## 4. Google Cloud Console vs local simulator settings

| Setting | Real Google | Offline simulator (compose e2e override) |
|---|---|---|
| `GOOGLE_CLIENT_ID` | Console OAuth client ID | `e2e-google-client-id` |
| `GOOGLE_CLIENT_SECRET` | Console client secret | `e2e-google-client-secret` |
| `GOOGLE_REDIRECT_URI` | `http://127.0.0.1:3000/api/v1/auth/google/callback` | same |
| `GOOGLE_AUTH_URI` | `https://accounts.google.com/o/oauth2/v2/auth` (default) | `http://127.0.0.1:18081/o/oauth2/v2/auth` |
| `GOOGLE_TOKEN_URI` | `https://oauth2.googleapis.com/token` | `http://mock-google:8000/token` |
| `GOOGLE_USERINFO_URI` | `https://openidconnect.googleapis.com/v1/userinfo` | `http://mock-google:8000/userinfo` |
| `GOOGLE_REVOKE_URI` | `https://oauth2.googleapis.com/revoke` | `http://mock-google:8000/revoke` |
| `GMAIL_API_BASE_URL` | `https://gmail.googleapis.com/gmail/v1` | `http://mock-google:8000/gmail/v1` |
| `GMAIL_PUBSUB_TOPIC` | `projects/<id>/topics/gmail-push` | `projects/e2e/topics/gmail` |
| `GMAIL_PUBSUB_SHARED_SECRET` | strong random secret | `e2e-pubsub-secret` |

---

## 5. Privacy, minimisation, retention and disconnect

- **Scopes:** only identity (`openid email profile`) and the three approved Gmail scopes are
  requested; no contacts, calendar, Drive or full mailbox settings.
- **Content minimisation:** Gmail raw messages are fetched only for message ids returned by sync /
  history; stored raw MIME lives on the `mail_store` volume, parsed plain text/metadata in MySQL.
  Email HTML is never rendered in the UI; risky links/attachments are shown as metadata only.
- **Third parties:** optional configured Groq explainer receives only redacted structured evidence
  on explicit Explain click (cached); VirusTotal receives only attachment hashes if enabled. Gmail
  content is not sent to any other party. Do not enable services you do not want handling evidence.
- **Secrets:** OAuth tokens are Fernet-encrypted in `mail_account`; logs/API/UI never include
  access/refresh tokens or client secret. `FERNET_KEY` rotation requires re-encryption procedure
  (documented in `docs/07_security.md`); rotating without it makes stored tokens unreadable
  (users reconnect Gmail).
- **Disconnect:** `POST /api/v1/gmail/disconnect` calls Google revoke, clears encrypted tokens and
  scopes, marks account disconnected, writes `gmail_disconnect` audit. Existing analyzed emails
  remain in the user's mailbox folders until the owner removes them at the database/volume level;
  there is no permanent delete/trash action in the app by policy.
- **Read state:** marking read/unread updates local state only and never modifies Gmail UNREAD labels.
- **Themes/preferences:** stored only in the browser's localStorage (`aetd.preferences`).
- **Data removal:** stop the stack and remove the `mysql_data`, `mail_store` and `jobs` volumes to
  erase a local deployment; never run destructive commands on shared/production data.

---

## 6. Scope justification

| Scope | Why it is needed | What we never do |
|---|---|---|
| `openid`, `email`, `profile` | Verify Google account identity, link `google_sub`, show name/email, avoid password storage for customers | No contacts/calendar/Drive |
| `gmail.modify` | Read messages + history for sync; move between AI folders/quarantine/priority; apply AI labels; mark spam | No permanent delete/trash, no background auto-send, no marking read on Gmail |
| `gmail.labels` | Create/read AI system labels (`AI-Quarantine`, `AI-Verified`, `Special-Queue`, `AI-Folder-*`) and cache label IDs | No label deletion |
| `gmail.send` | Send only when the user explicitly clicks Send in compose/reply with confirmation, thread headers and attachments | No automatic/background/scheduled sending |

---

## 7. Limitations (honest list for viva/evaluation)

- **Live Google not exercised in CI** without owner GCP credentials; CI runs the full flow against
  the local simulator and unit/integration tests mock HTTP at the boundary (`test_google_oauth.py`,
  `test_gmail_client.py`, `test_gmail_sync.py`, `test_gmail_pubsub.py`, `test_gmail_routing.py`,
  `test_gmail_send.py`). Add real credentials in `.env` to verify live.
- OAuth Testing-mode apps are limited to listed test users and may show an "unverified app" warning;
  verification is not required for a college demo with test users.
- Gmail push requires a public HTTPS endpoint; without it use Sync now / beat polling. Watch renewal
  and history fallback are implemented and tested.
- Gmail-provided mail often hides the sender's origin IP; the location panel says unavailable rather
  than guessing. Headers can be forged.
- Read/unread state is local (Gmail UNREAD label unchanged) by policy.
- App-level attachments in compose/reply are capped at 5 files, 2 MB each / 5 MB total and safe MIME
  types (PDF, TXT, CSV, PNG, JPG, GIF, ZIP); raw executable attachments are rejected.
- No permanent delete/trash, no auto-send; customers cannot see global data; only `admin` is the
  owner/SOC role.
- The offline simulator uses synthetic sample emails only; reset it with `POST /__sim/reset`.

---

## 8. Viva demo script (10–15 minutes)

1. **Offline stack or real setup** — start compose (offline simulator override or real `.env`), open
   `http://127.0.0.1:3000`.
2. **Google login** — click **Sign in with Google** (simulator: **Allow access**). Show the Gmail
   account is auto-connected in the sidebar; mention OAuth PKCE + encrypted tokens + no password/raw
   token fields.
3. **Sync and auto-routing** — click **Sync now**, open **All mail**; show sample clean/phishing/spam
   mail routed automatically to AI-Verified / AI-Quarantine / Spam and folder unread numbers.
4. **Unread / read & filters** — show bright UNREAD rows and muted READ rows; open a message and point
   out the sidebar unread number dropping; demonstrate filters (Read state, Risk level, INCOMPLETE) and
   search.
5. **Content-first reader + Forensic Diagnosis X-Ray** — point out message content is immediately
   visible and the forensic card is collapsed showing only score/category + logo; click **View report**
   to expand plain-English findings/failed-module INCOMPLETE warning/technical details. Show feedback
   appears only on AI spam/quarantine mail.
6. **Reply / Compose** — click **Reply**: show recipient + `Re:` subject auto-filled; in Compose show
   recipient suggestions from known senders and upload a small attachment; tick confirmation and Send
   (simulator records it; no auto-send).
7. **Special Queue & quarantine** — click **Always allow sender** (shows Special Queue notice; future
   mail bypasses heavy scanning) and **Quarantine** (folder + Gmail label sync + audit). Show
   **Trusted senders** management page.
8. **Settings** — open **Settings**, switch theme (Gmail Contrast / Sketch Paper / High Contrast) and
   the mark-read-on-open preference; explain local-only storage.
9. **SOC view** — sign out, login as the owner/admin password, click **SOC view**: overview metrics,
   global filterable threat queue with override actions, account/sync/watch health, allowlist
   oversight, audit log; toggle **Back to inbox**.
10. **Security/limitations** — show user has no SOC toggle/admin nav; mention 404 cross-tenant,
    403 SOC for users, no delete/trash, no background auto-send, read state local, live Google needs
    owner GCP credentials + simulator covers CI, and logs/API never leak tokens.
