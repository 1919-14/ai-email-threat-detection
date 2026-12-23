# API (proposed, /api/v1, JWT, roles admin|analyst)
| Method | Path | Role |
|---|---|---|
| POST | /auth/login | all |
| GET/POST | /accounts, POST /accounts/{id}/sync | admin |
| GET | /status (queue, services, last sync) | admin |
| POST | /emails/upload (.eml) | both |
| GET | /emails, /emails/{id} (pagination `limit` 1..100, `offset`; detail gives plain-text body, links incl. mismatch flag, attachment metadata) | analyst |
| GET | /reports, /reports/{id} (filters: `level=low\|medium\|high\|critical`, inclusive `date_from`/`date_to`; pagination `limit` 1..100, `offset`; detail gives summary, four module results, nested email) | analyst |
| POST | /reports/{id}/explain (first click calls Groq with redacted structured evidence and saves; later clicks return saved copy) | analyst |
| POST | /reports/{id}/feedback (label `correct\|false_positive\|false_negative`, optional comment) | analyst |
| GET | /feedback/export?format=csv\|json (CSV attachment default; JSON `{items,total}`) | analyst |
| GET/POST | /reference-pages | admin |
| GET | /health | public |

Dashboard pages: login, inbox with risk badges, report detail (module cards, evidence, Leaflet sender
map with offline fallback, post-it explanation, feedback form), admin workspace (`#/admin`: accounts,
reference pages, system status; admin role only). Never render email HTML raw; show sanitised text,
and make suspicious links non-clickable.
