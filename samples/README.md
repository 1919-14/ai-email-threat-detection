# Sample emails

Small synthetic `.eml` fixtures for demos and API/UI tests. They use only
reserved domains (`example`, `example.org`, `example.com`, RFC 5737/3849 IP
ranges) and contain no real personal data or malware.

| File | What it demonstrates |
|---|---|
| `clean.eml` | Ordinary team message; low risk, no suspicious links or attachments |
| `spam.eml` | Prize/gift-card lure with urgency and a fake account-closure threat |
| `phishing-text.eml` | Credential phishing text plus a look-alike sender link whose anchor text points at a different domain |
| `forged-headers.eml` | Spoofed display name, look-alike domain, failing SPF/DKIM/DMARC headers and an HTML-only body |
| `xss.eml` | Hostile HTML fixture: script tags, event handlers, `javascript:` links and hidden iframe; must render as inert text |

Upload one through `POST /api/v1/emails/upload` (or the dashboard) to produce a
report with four module results. Attachments and live link rendering are
covered by dedicated fixtures under `backend/tests/fixtures/`.
