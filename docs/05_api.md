# API (proposed, /api/v1, JWT, roles admin|user)
Roles: `admin` = SOC role with global read/admin APIs; `user` = own mailbox/emails/reports/allowlist only
(cross-user reads/actions return 404/403). The legacy table/column `analyst`/`analyst_id` is retained as
the user id; the old `analyst` role is invalid and migrates to `user`.
| Method | Path | Role |
|---|---|---|
| POST | /auth/login | all |
| GET | /auth/google/start (302 consent with PKCE/state), GET /auth/google/callback, POST /auth/google/exchange | public (single-use state + PKCE, exchange code) |
| GET | /gmail/status, POST /gmail/connect, POST /gmail/disconnect | admin, user (own accounts) |
| POST | /gmail/accounts/{id}/sync | owner/admin (queues Gmail sync) |
| GET | /allowlist (own entries; admin oversight all), POST /allowlist ({kind?: email\|domain, value, note?}), DELETE /allowlist/{id} (own only) | admin, user |
| POST | /emails/compose ({to, cc?, bcc?, subject?, body, attachments?, confirmed:true}); /emails/{id}/reply ({body, attachments?, confirmed:true}) — explicit user action only, audited | admin, user (own Gmail) |
| GET | /folders (standard + custom folder counts; scoped) | admin, user |
| POST | /emails/{id}/quarantine, /verify, /unquarantine, /mark-spam, /move ({folder}) | owner/admin (approved Gmail modify + audit; 503 retryable on failure) |
| POST | /gmail/pubsub (shared secret or OIDC JWT verified; Google Pub/Sub push) | public with verification |
| GET/POST | /accounts, POST /accounts/{id}/sync | admin |
| GET | /status (queue, services, last sync) | admin |
| POST | /emails/upload (.eml; per-user upload account) | admin, user |
| GET | /emails, /emails/{id} (pagination `limit` 1..100, `offset`; own rows for users, all for admin) | admin, user |
| GET | /reports, /reports/{id} (filters level/date; own rows for users, all for admin) | admin, user |
| POST | /reports/{id}/explain (first click calls Groq with redacted structured evidence and saves; later clicks return saved copy; owner/admin only) | admin, user |
| POST | /reports/{id}/feedback (label `correct\|false_positive\|false_negative`, optional comment; owner/admin only) | admin, user |
| GET | /feedback/export?format=csv\|json (CSV attachment default; JSON `{items,total}`) | admin (SOC) |
| GET/POST | /reference-pages | admin |
| GET | /health | public |

Dashboard pages: login, inbox with risk badges, report detail (module cards, evidence, Leaflet sender
map with offline fallback, post-it explanation, feedback form), admin workspace (`#/admin`: accounts,
reference pages, system status; admin role only). Never render email HTML raw; show sanitised text,
and make suspicious links non-clickable.
