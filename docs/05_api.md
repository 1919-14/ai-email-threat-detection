# API (implemented, /api/v1, JWT, roles admin|user)
Roles: `admin` = SOC role with global read/admin APIs; `user` = own mailbox/emails/reports/allowlist only
(cross-user reads/actions return 404/403). The legacy table/column `analyst`/`analyst_id` is retained as
the user id; the old `analyst` role is invalid and migrates to `user`.
| Method | Path | Role |
|---|---|---|
| POST | /auth/login | all |
| GET | /auth/google/status (public readiness probe: `{configured}`) | public |
| GET | /auth/google/start (302 consent with PKCE/state), GET /auth/google/callback, POST /auth/google/exchange | public (single-use state + PKCE, exchange code; login also auto-connects Gmail) |
| GET | /gmail/status (includes live sync/analysis progress fields `sync_status`, `sync_phase`, `sync_total`, `sync_processed`, `analysis_total`, `analysis_processed`, `pending_analysis`), POST /gmail/connect, POST /gmail/disconnect | admin, user (own accounts) |
| POST | /gmail/accounts/{id}/sync | owner/admin (queues Gmail sync) |
| GET | /allowlist (own entries; admin oversight all), POST /allowlist ({kind?: email\|domain, value, note?}), DELETE /allowlist/{id} (own only) | admin, user |
| POST | /emails/compose ({to, cc?, bcc?, subject?, body, attachments?, confirmed:true}); /emails/{id}/reply ({body, attachments?, to?, subject?, confirmed:true} — `to`/`subject` prefilled but editable; explicit user action only, audited; successful sends save a local Sent copy) | admin, user (own Gmail) |
| GET | /soc/overview (global aggregate metrics), /soc/threats (global threat queue filters level/date/folder/label/incomplete/search/owner_email, pagination), /soc/allowlist (read-only oversight all users), /soc/accounts-health (owner/sync/watch/error metadata, never tokens), /soc/audit (mailbox actions audit action/result filters, pagination) | admin (SOC) only; regular users get 403 |
| GET | /folders (standard Inbox/Sent/Special Queue/AI-Verified/AI-Quarantine/Spam + custom folders with total `count` and `unread_count`; scoped) | admin, user |
| POST | /emails/{id}/quarantine, /verify, /unquarantine, /mark-spam, /move ({folder}) | owner/admin (approved Gmail modify + audit; 503 retryable on failure) |
| POST | /gmail/pubsub (shared secret or OIDC JWT verified; Google Pub/Sub push) | public with verification |
| GET/POST | /accounts, POST /accounts/{id}/sync | admin (Gmail create rejected 400: connect via Google OAuth; IMAP/EML remain read-only) |
| GET | /status (queue, services, last sync) | admin |
| POST | /emails/upload (.eml; per-user upload account) | admin, user |
| GET | /emails, /emails/{id} (pagination `limit` 1..100, `offset`; `folder` incl. `unverified`, `sent`, `custom:*`; `search` subject/sender/body; `unread=true\|false`; `level=low..critical`; `incomplete=true\|false`; `snippet`, `is_read`, `read_at`; detail includes chronological `thread`, attachments with `safe_image`, own rows for users, all for admin) | admin, user |
| GET | /attachments/{id}/content (raster PNG/JPEG/GIF/WebP attachment; owner/admin scope; blocked for malicious/suspicious/quarantined/spam mail; magic-byte/path/size revalidation; 403 otherwise) | admin, user |
| GET | /emails/{id}/remote-image?src= (SSRF-safe proxy for remote `<img src>` URLs extracted from that email; owner/admin scope; blocked for malicious/quarantined/spam mail; raster magic-byte validation; 403/502 on failure) | admin, user |
| POST | /emails/{id}/read, /emails/{id}/unread (owner-scoped read state; drives folder `unread_count`; local app state) | owner/admin |
| GET | /emails/recipient-suggestions?q= (owner-scoped known sender/allowlist email suggestions for compose/reply To field) | admin, user |
| GET | /reports, /reports/{id} (filters level/date/folder/search; own rows for users, all for admin) | admin, user |
| POST | /reports/{id}/explain (first click calls Groq with redacted structured evidence and saves; later clicks return saved copy; owner/admin only) | admin, user |
| POST | /reports/{id}/feedback (label `correct\|false_positive\|false_negative`, optional comment; owner/admin only) | admin, user |
| GET | /feedback/export?format=csv\|json (CSV attachment default; JSON `{items,total}`) | admin (SOC) |
| GET/POST | /reference-pages | admin |
| GET | /health | public |

Consumer UI (`#/inbox` Gmail-like sketch layout, themes in `#/settings`): Google OAuth login button +
Google-only login with admin promotion for `ADMIN_EMAIL` (`#/oauth?code=...` single-use exchange), sidebar Compose + folders All mail/
Inbox/Sent/Special Queue/AI-Verified/AI-Quarantine/Spam/custom with unread numbers (Sent shows total) +
Trusted senders + Analyse custom mail (upload `.eml` dialog) + Settings, top mail search, inbox filters
(read state, risk level, INCOMPLETE), auto-sync + auto-refresh every 5s with top loader bar and pull-down
refresh, bright unread vs muted read rows, Sent folder showing local copies of sent/replied mail with
`To:` and editable reply To/`Re:` subject, reader (`#/emails/{id}`) shows sanitised plain-text content
first with a collapsed Forensic Diagnosis X-Ray (score/category/logo, expands to full findings + technical
details), non-clickable links, attachment metadata, auth/geo summary, mailbox actions
(quarantine/verify/mark spam/move/mark read-unread/reply/always allow sender/domain), compose with
attachments and recipient suggestions, explanation and feedback only on AI spam/quarantine mail. AI
auto-routing: low -> AI-Verified, high/critical phishing -> AI-Quarantine, spam-style -> Spam, trusted
sender -> Special Queue; user mark-spam -> Spam. Legacy `#/reports` routes remain. Admin workspace
(`#/admin`): Gmail OAuth connect button (no raw token/password fields), read-only IMAP/EML accounts,
reference pages, system status. SOC view (`#/soc`, admin-only header toggle "SOC view"/"Back to inbox"):
aggregate metrics (emails processed, quarantined, verified, allowlisted, failed modules, incomplete
reports, high/critical, Gmail connected, sync errors, active watches, audit events), global filterable
threat queue with quarantine/verify/mark-spam/move overrides and report drill-down, account/sync/watch
health, trusted senders oversight, recent mailbox action audit. Regular users see no toggle and get a
blocked route/403. Never render email HTML raw; suspicious links are non-clickable spans.