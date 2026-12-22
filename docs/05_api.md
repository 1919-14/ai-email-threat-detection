# API (proposed, /api/v1, JWT, roles admin|analyst)
| Method | Path | Role |
|---|---|---|
| POST | /auth/login | all |
| GET/POST | /accounts, POST /accounts/{id}/sync | admin |
| GET | /status (queue, services, last sync) | admin |
| POST | /emails/upload (.eml) | both |
| GET | /emails, /emails/{id} | analyst |
| GET | /reports, /reports/{id} (filters: level, date) | analyst |
| POST | /reports/{id}/explain | analyst |
| POST | /reports/{id}/feedback | analyst |
| GET/POST | /reference-pages | admin |
| GET | /health | public |

Dashboard pages: login, inbox with risk badges, report detail (module cards, evidence, sender map),
explain + feedback, admin (accounts, reference pages, status). Never render email HTML raw; show
sanitised text, and make suspicious links non-clickable.
