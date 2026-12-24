# Module specifications (implemented, Phase 9)

All modules below are implemented and covered by tests; thresholds/weights live in config where
noted. Architecture diagram: `docs/diagrams/15_architecture.png`; acceptance evidence is in
`docs/acceptance_report.md`.

## Ingest

- **Gmail (OAuth 2.0 + PKCE S256, single-use state, single-use SPA exchange code):** login with
  Google auto-connects Gmail; scopes are identity (`openid email profile`) + `gmail.modify`,
  `gmail.labels`, `gmail.send` only for explicit user-permitted actions (AI-* labels,
  quarantine/priority moves, mark spam, confirmed compose/reply send). Full sync plus incremental
  history sync using `history_cursor` with 404/410 fallback, idempotent by Gmail message id + raw
  hash, bounded retries, watch creation/renewal, Pub/Sub push endpoint with shared-secret or OIDC
  JWT verification and `messageId` replay suppression. Tokens and PKCE verifiers are
  Fernet-encrypted at rest; no raw Gmail token/password UI; `POST /accounts` rejects
  `provider=gmail` with 400.
- **IMAP over TLS (legacy, read-only):** `BODY.PEEK` so mail stays unread; secrets encrypted.
- **`.eml` upload:** sidebar "Analyse custom mail" dialog uploads into a per-user owner-scoped EML
  account through the real parse/analyze pipeline; raw upload filename never used as a path.
- **No delete/trash and no background/auto-send** anywhere in code, APIs or UI.
- Store raw MIME on the `mail_store` volume + DB row; idempotency unique keys
  `(account_id, message_hash)` and `(account_id, gmail_message_id)`.

## Gmail sync, routing and mailbox actions

- `GmailSyncService` uses two-phase sync: phase 1 ingests/parses all listed messages quickly into
  the local **Unverified** holding folder (committing per message; newest visible immediately);
  phase 2 analyses pending Unverified messages one by one (newest first), and each finished report
  auto-routes to AI-Verified / AI-Quarantine / Spam / Special Queue / Inbox (medium or failed-routing
  falls back to Inbox locally). Live progress (`sync_total`/`sync_processed`, `sync_phase`,
  `analysis_total`/`analysis_processed`) is exposed via `/gmail/status` for the non-hiding top loading
  bar (`x of y emails synced`, then `a of n analysed`). It persists Gmail message/thread ids, label
  ids and folder; `GmailApiClient` reads raw MIME/history and caches label IDs in `gmail_label`.
- Auto-routing after report finalisation: low → AI-Verified; high/critical phishing →
  AI-Quarantine; high/critical spam-style → Spam; trusted allowlist → Special Queue; medium/pending
  stays Inbox. Changes use diff-only `messages.modify` (never delete/trash), update local folder and
  write `mailbox_action_audit`; Gmail failure audits error and returns retryable 503 with no local
  folder change.
- Explicit user mailbox actions (quarantine, verify safe, mark spam, move to inbox) and
  Special Queue allowlist CRUD (per-user email/domain normalized, duplicate 409, exact/subdomain
  match, never look-alikes; removal audited and restores future analysis). Trusted matches bypass
  inference with complete low-risk reports containing skipped `trusted_sender_bypass` verdicts.
- Read state is local app state (`email.is_read` / `read_at`): `POST /emails/{id}/read` and
  `/unread` are owner-scoped; Gmail UNREAD labels are not modified. Folders return total/unread
  counts; Inbox supports read-state, risk-level, INCOMPLETE and search filters; opened mail reduces
  unread counts per the mark-read-on-open preference.
- Successful compose/reply saves a read local Sent copy (`folder='sent'`, `recipients` summary,
  no report), excluded from unread counts and readable content-first.

## Parsing and context

Python `email` with `policy.default`. Extract headers, decoded text and HTML sanitised to plain
text, links (href + visible text + plain-text URLs, punycode/IDN normalised, anchor/domain mismatch
`is_domain_mismatch`), inline and attached images, attachments (magic-byte type, SHA-256, safe
generated filename, stored under the mail store). Handles nested `message/rfc822`, bad charsets,
huge and malformed mail. Limits: 25 MB mail, 50 links, archive depth 3, size/ratio caps against zip
bombs; parser rejection records `email.parse_error` and produces an INCOMPLETE report, never safe.

## Sender IP and geolocation

Walk `Received` headers from the trusted (top) end; take the first public IP outside provider hops.
Parse SPF/DKIM/DMARC from `Authentication-Results`. Geolocate with MaxMind GeoLite2 (bundled LFS
database) behind an interface; when Gmail hides the sender IP, show "unavailable". UI labels it
"sending server location", not the person's location; headers can be forged.

## Text analyzer

- **Default offline TF-IDF + calibrated LogisticRegression** (`tfidf-logreg-v1`, committed
  artifact) on subject + plain text body; optional fine-tuned **Laya** (`laya-email-ft-v1`) behind
  `TEXT_MODEL_BACKEND=laya` (public Kaggle checkpoint, Apache-2.0). Laya is an open-weights encoder
  answering typed questions, not a chat LLM; chunks are aggregated by max.
- Evaluated metrics in `ml/reports/model_card.md`, `baseline_metrics.*`, `laya_metrics.*`: TF-IDF
  baseline test F1 0.9844 / FPR 0.0067 (rebuilt split F1 0.9932); fine-tuned Laya F1 0.9680 / FPR
  0.0200; stock Laya does not meet A5. A missing/broken model fails the text module → INCOMPLETE.
- Additional deterministic evidence: header auth failures, urgency/threat/financial language,
  credential request, rule signals.
- **False-positive calibration:** `BENIGN_ATTACHMENT_SCORE_CAP = 0.25` caps benign
  password-protected attachment notices; `BENIGN_TRANSACTIONAL_SCORE_CAP = 0.25` caps ordinary
  transactional acknowledgements (receipts, shipping/itinerary notifications, evidence
  `text_transactional_acknowledgement`) only when no risk/credential/account-action wording is
  present.
- **Mixed-set evaluation:** 57 deterministic synthetic fixtures (`ml/fixtures/mixed/`) run through
  the real offline pipeline (`python -m ml.eval.evaluate_e2e` → `ml/reports/e2e_eval.*`): flagged
  accuracy/precision/recall/F1 1.0, FPR 0.0 (24 benign, 33 threat), severity expectations 57/57,
  0 INCOMPLETE. High-risk band precision 1.0 / recall 0.6364.

## Link analyzer

- Fast checks: DNS A/MX/NS/TXT, domain age (RDAP), TLS certificate, redirects, lexical signals
  (IP host, punycode, look-alike brands, shorteners). All fetches SSRF-guarded (public http/https
  only, validated on every DNS address and redirect).
- Render: isolated `browser` service returns final URL, screenshot and HTML; downloads off, fresh
  context, timeouts/resource limits. Visual match against `reference_page` screenshots; high-signal
  brand clone (looks like brand X, registrable domain not brand X) forces risk ≥85.
- Source analysis: extract forms, password fields, external form actions, hidden iframes,
  obfuscated JS; classify snippets with rules + optional model (never whole pages).
- Bounded LLM agent: primary provider DeepSeek via TokenRouter (`LLM_PROVIDER=deepseek`,
  `DEEPSEEK_MODEL_AGENT=deepseek/deepseek-v4.1-flash-1214-free`) with Groq `openai/gpt-oss-20b` as
  automatic fallback when DeepSeek is unavailable (missing key/timeout/429/HTTP error); max 6 steps
  and 60 s per URL, tools `dns_lookup`, `domain_info`, `render_page`, `compare_reference`,
  `analyze_source`, one tool call at a time; score comes from deterministic tool outputs. Untrusted
  page/content is delimited and validated; prompt injection cannot change instructions or tool
  permissions; URLs restricted to this email or their redirects. LLM failure/429 falls back to a
  fixed deterministic tool sequence. DeepSeek thinking is controlled by `DEEPSEEK_REASONING_EFFORT`
  (default `low`; `off`/`none` supported) with a 60 s timeout so slow TTFT/thinking still completes.
- Evaluation: 64 labelled local URLs, precision 1.0, recall 1.0, F1 1.0, FPR 0.0; brand clones
  10/10. Live network checks and rendering are settings, off by default in tests/demo.

## Image analyzer

Remote HTML `<img src="http...">` tags are extracted (max 30, normalized) and analyzed as `image_remote_reference` / `image_remote_tracking` evidence so image analysis is not skipped for HTML-only image emails; remote images are lazily fetched only via the safe proxy when the reader opens them, and never at ingest or for malicious/quarantined/spam emails. Inline/attached raster images are rendered unless the email or image analyzer marks them suspicious/malicious (SVG/HTML/oversized still blocked).

Magic bytes vs extension (`image_extension_mismatch` weight raised to 0.6 in P8.3, a suspicious
indicator rather than definitive alone), appended data after end-of-image marker, embedded
archive/executable/payload signatures (`image_embedded_payload`), SVG active content
(`image_svg_active_content`), EXIF/metadata anomalies, LSB chi-square/entropy weak signal only,
decompression-bomb limits. Appended data, fake extension, embedded archive and metadata payload
fixtures flagged; clean images not.

## Document analyzer

Static analysis only (never executes attachments): PDF bounded object scan + zlib stream decode
for JavaScript/OpenAction/Launch/embedded files/XFA/AA/RichMedia; OOXML zip caps + lazy oletools
VBA macro detection; in-repo YARA rules (EICAR, PDF active actions, macro/PowerShell); weak
entropy signal; existing EICAR/executable/archive/mismatch/legacy checks. VirusTotal v3 hash-only
lookup (`lookup_hash`, never uploads files), cached, rate limited; "unknown hash" is not "clean".
Sandbox (`sandbox` service): no network, non-root, read-only rootfs, tmpfs, cap_drop ALL,
no-new-privileges, memory/CPU/pid/time limits, job volume, no Docker socket. `.eml`/fixture checks
flag EICAR, macro and PDF-JavaScript; clean documents stay low.

## Risk scoring (`RiskScorer`)

- For modules with status ok/partial: `risk = 100 * (1 - Π(1 - w_i * s_i))`; defaults text 0.6,
  link 0.9, image 0.5, document 0.95.
- Overrides/floors: VirusTotal malicious ≥3 engines → ≥90; brand clone wrong domain → ≥85;
  high-confidence credential-phishing text (text module ok/partial, score ≥0.9, evidence
  `text_credential_request` plus urgency/threat/financial lure) → ≥65; high-confidence malicious
  attachment indicator (e.g. embedded payload, SVG active content, executable/EICAR, macro, PDF
  JS/Launch, YARA match) → ≥65 (`settings.risk_high_confidence_floor = 65.0`).
- Levels: 0–29 low, 30–59 medium, 60–79 high, 80–100 critical. Any failed module → report flagged
  `INCOMPLETE` (never safe). Weights/floor live in config; evidence stored behind the score.

## Explanation (DeepSeek via TokenRouter primary, Groq fallback, optional)

Only on click. Sends structured evidence for the current report plus bounded, redacted context from
the other messages in the same conversation thread (subject, role, timestamp, risk level/summary,
findings and redacted plain-text excerpt, max 12 messages / 6000 chars); redacts addresses/URL
queries/tokens. Primary model `deepseek/deepseek-v4.1-flash-1214-free` at `https://api.tokenrouter.com/v1`
(`DEEPSEEK_API_KEY`, `DEEPSEEK_REASONING_EFFORT`, 60 s timeout, 2000 max tokens for slow TTFT/thinking);
automatic fallback to Groq `openai/gpt-oss-120b` (`GROQ_API_KEY`, 15 s timeout) if DeepSeek is
missing/unavailable/errors. Saved once (`explanation` table) and returned on later clicks with no new
LLM call. Timeout, 429 backoff and deterministic template fallback.

## Feedback

Feedback is available only on AI spam/quarantine mail: correct / false positive / false negative +
comment (≤2000 chars). Admin-only CSV/JSON export for later retraining.

## Consumer UX (React 19 SPA)

- Hand-drawn sketch theme with dark chrome / light mailbox contrast and Settings themes (Gmail
  Contrast, Sketch Paper, High Contrast) + mark-read-on-open preference stored in browser
  `localStorage` (`aetd.preferences`), never server-side.
- Gmail-like inbox: Compose, All mail/Sent/standard/custom folders, unread counts, bright UNREAD
  vs muted READ rows, read/risk/INCOMPLETE filters + search, Analyse custom mail dialog, auto-sync
  on load + 5 s auto-refresh with inline refresh bar, manual Refresh, and pull-to-refresh
  (`usePullToRefresh` + `PullRefreshIndicator`): touch single-finger swipe or desktop
  trackpad/mouse downward overscroll at the top (resistance 0.5, max 112 px, threshold 76 px),
  circular rotating sketch spinner held at least 1.1 s (`MIN_REFRESH_MS`) so it never flashes or
  looks like an error/reset; existing rows stay visible.
- Reader: content first (sanitised plain text, never raw HTML, links non-clickable spans),
  collapsed Forensic Diagnosis X-Ray (score/category/logo; expands to findings/modules; INCOMPLETE
  says "NOT fully verified"/never safe), attachment metadata, sender location map, read/unread
  action, Reply prefilled with editable To + `Re:` subject, attachments and recipient suggestions,
  feedback only on AI spam/quarantine mail.
- Compose/Reply: explicit confirmation checkbox, connected Gmail + `gmail.send`, per-user rate
  limit, plain-text HTML stripping, thread headers (`In-Reply-To`/`References`), safe attachments
  (5 files, 2 MB each / 5 MB total), recipient suggestions from own known senders/allowlist,
  every attempt audited, failure 502/503 without fake success, no auto-send.

## Admin / SOC

- Admin workspace: accounts (Gmail connect via OAuth only, read-only IMAP/EML add), reference
  pages, system status.
- SOC dashboard (`#/soc`, admin only): overview metrics, global threat queue with filters and
  quarantine/verify/mark-spam/move-to-inbox overrides + report drill-down, account/sync/watch
  health without secrets (watch active, sync error, token-stored flag only), allowlist oversight,
  mailbox audit filters. All `/api/v1/soc/*` endpoints require `admin`.
