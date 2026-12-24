# API (proposed, /api/v1, JWT, roles admin|user)
Roles: `admin` = SOC role with global read/admin APIs; `user` = own mailbox/emails/reports/allowlist only
(cross-user reads/actions return 404/403). The legacy table/column `analyst`/`analyst_id` is retained as
the user id; the old `analyst` role is invalid and migrates to `user`.
| Method | Path | Role |
|---|---|---|
| POST | /auth/login | all |
| GET | /auth/google/status (public readiness probe: `{configured}`) | public |
| GET | /auth/google/start (302 consent with PKCE/state), GET /auth/google/callback, POST /auth/google/exchange | public (single-use state + PKCE, exchange code; login also auto-connects Gmail) |
| GET | /gmail/status, POST /gmail/connect, POST /gmail/disconnect | admin, user (own accounts) |
| POST | /gmail/accounts/{id}/sync | owner/admin (queues Gmail sync) |
| GET | /allowlist (own entries; admin oversight all), POST /allowlist ({kind?: email\|domain, value, note?}), DELETE /allowlist/{id} (own only) | admin, user |
| POST | /emails/compose ({to, cc?, bcc?, subject?, body, attachments?, confirmed:true}); /emails/{id}/reply ({body, attachments?, confirmed:true}) — explicit user action only, audited | admin, user (own Gmail) |
| GET | /soc/overview (global aggregate metrics), /soc/threats (global threat queue filters level/date/folder/label/incomplete/search/owner_email, pagination), /soc/allowlist (read-only oversight all users), /soc/accounts-health (owner/sync/watch/error metadata, never tokens), /soc/audit (mailbox actions audit action/result filters, pagination) | admin (SOC) only; regular users get 403 |
| GET | /folders (standard + custom folder counts; scoped) | admin, user |
| POST | /emails/{id}/quarantine, /verify, /unquarantine, /mark-spam, /move ({folder}) | owner/admin (approved Gmail modify + audit; 503 retryable on failure) |
| POST | /gmail/pubsub (shared secret or OIDC JWT verified; Google Pub/Sub push) | public with verification |
| GET/POST | /accounts, POST /accounts/{id}/sync | admin (Gmail create rejected 400: connect via Google OAuth; IMAP/EML remain read-only) |
| GET | /status (queue, services, last sync) | admin |
| POST | /emails/upload (.eml; per-user upload account) | admin, user |
| GET | /emails, /emails/{id} (pagination `limit` 1..100, `offset`; `folder` incl. `custom:*`; `search` subject/sender/body; `snippet`; own rows for users, all for admin) | admin, user |
| GET | /reports, /reports/{id} (filters level/date/folder/search; own rows for users, all for admin) | admin, user |
| POST | /reports/{id}/explain (first click calls Groq with redacted structured evidence and saves; later clicks return saved copy; owner/admin only) | admin, user |
| POST | /reports/{id}/feedback (label `correct\|false_positive\|false_negative`, optional comment; owner/admin only) | admin, user |
| GET | /feedback/export?format=csv\|json (CSV attachment default; JSON `{items,total}`) | admin (SOC) |
| GET/POST | /reference-pages | admin |
| GET | /health | public |

Consumer UI (`#/inbox` Gmail-like sketch layout): Google OAuth login button + owner/SOC password fallback
(`#/oauth?code=...` single-use exchange), sidebar Compose + folders All mail/Inbox/Special Queue/
AI-Verified/AI-Quarantine/Spam/custom + Trusted senders, top mail search, inbox list with risk/INCOMPLETE
badges, reader (`#/emails/{id}`) with plain-text body, non-clickable links, attachment metadata, auth/geo
summary, mailbox actions (quarantine/verify/mark spam/move/reply/always allow sender/domain), Forensic
Diagnosis X-Ray (plain-English findings, INCOMPLETE clearly NOT fully verified, expandable technical
details), explanation and feedback. Legacy `#/reports` routes remain. Admin workspace (`#/admin`): Gmail
OAuth connect button (no raw token/password fields), read-only IMAP/EML accounts, reference pages, system
status. SOC view (`#/soc`, admin-only header toggle "SOC view"/"Back to inbox"): aggregate metrics
(emails processed, quarantined, verified, allowlisted, failed modules, incomplete reports, high/critical,
Gmail connected, sync errors, active watches, audit events), global filterable threat queue with
quarantine/verify/mark-spam/move overrides and report drill-down, account/sync/watch health, trusted
senders oversight, recent mailbox action audit. Regular users see no toggle and get a blocked route/403. Never render email HTML raw; suspicious links are non-clickable spans.
