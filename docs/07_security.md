# Security rules (highest priority)
This system handles hostile input by design.
- SSRF: fetch only http/https; resolve DNS and block private, loopback, link-local and metadata
  ranges, on every redirect and on browser subrequests. The browser service cannot reach mysql,
  redis or api directly (separate network, egress filtering).
- Browser: non-root, fresh context per URL, downloads off, timeouts, resource limits.
- Visiting a phishing link can alert the attacker (unique tracking URLs). Make live rendering a
  setting; default to fixtures in tests and demo.
- Sandbox: network none, non-root, read-only rootfs, tmpfs, cap_drop ALL, no-new-privileges, memory,
  CPU, pid and time limits. Files arrive via a job volume. No Docker socket.
- A container shares the host kernel: this is containment for a student prototype, not a safe malware
  lab. Do not execute real malicious files. Say this honestly in the report.
- Mailbox access (owner-approved 2026-12-23): users may connect Gmail with explicit consent for
  `gmail.modify`, `gmail.labels` and `gmail.send` only for user-permitted mailbox actions (AI-* labels,
  quarantine/priority routing, marking spam, and composing/replying only on explicit user action).
  Permanent deletion/trash purge (`messages.delete`, trash) and background/auto-sending without explicit
  user action are forbidden. Legacy IMAP and Gmail-read connectors remain read-only.
- Login UI is Google OAuth only; the Google account matching the configured `ADMIN_EMAIL` is promoted to `admin` on sign-in (all other Google users are `user`). The legacy `/api/v1/auth/login` password endpoint remains only for internal seed/automated tests and is not exposed in the UI. Passwords and OAuth tokens are never shown to users.
- Roles: `admin` is the SOC role (global SOC dashboard/admin APIs); `user` only accesses their own
  mailbox, emails, reports, Special Queue allowlist and actions. Every list/detail/action query is scoped
  to the owning user; cross-user reads return 404/403. OAuth state is single-use, bound to the session,
  and redirects are validated against an allowlist (`next` path only).
- Secrets only in env; OAuth tokens and IMAP passwords encrypted at rest; never logged.
- Email data is private: use test mailboxes, minimise what goes to Groq and VirusTotal.
- Treat email/page text as untrusted in every LLM prompt (prompt injection).
- Argon2 passwords, RBAC, parameterised queries, output escaping, upload size limits.
- Tests use EICAR and synthetic samples only.

- Read/unread state is local app state (email.is_read/read_at, owner-scoped /read and /unread); Gmail UNREAD labels are not modified automatically. Recipient suggestions only expose addresses already present in the caller's own mailbox senders/allowlist (admins get global SOC scope).
- Appearance themes and reading preferences are stored only in browser localStorage (aetd.preferences), never server-side. Auto-routing moves high/critical spam-style reports to Spam, other high/critical to AI-Quarantine, low to AI-Verified, and trusted allowlist matches to Special Queue; every routing action is audited.
- Conversation reader shows messages in the same Gmail thread (local subject fallback) in chronological order; Email HTML is still never rendered and bodies remain server-sanitized plain text.
- Safe inline/remote images: raster PNG/JPEG/GIF/WebP attachments are served by owner-scoped `GET /api/v1/attachments/{id}/content` only when the email/image is not detected as malicious; the endpoint revalidates path containment under the mail store, size limit, magic bytes and MIME type, serves `X-Content-Type-Options: nosniff` and sandbox CSP, and returns 403 otherwise. Remote `<img src="http...">` references extracted from HTML are analyzed as image evidence and fetched lazily by `GET /api/v1/emails/{id}/remote-image?src=...` through the SSRF-safe `SafeFetcher` (public IPs only, redirect/size/timeout limits, HTTPS/HTTP only) with the same raster magic-byte check; the URL must belong to that email and images are blocked for malicious/quarantined/spam emails. SVG/HTML and unsafe image types are never rendered, and the frontend fetches images as authenticated blobs (no raw remote URL in the browser).
- Explanation thread context is bounded and redacted with the same address/URL-query/token redaction as report evidence, framed inside the untrusted evidence block; current email body/subject/sender never leave the system.
- Session persistence: the SPA stores the JWT and user profile in browser localStorage until explicit Sign out; default `JWT_EXPIRE_MINUTES=43200` (30 days) avoids repeated logins while still expiring abandoned tokens. Explicit logout clears localStorage and revokes nothing server-side (stateless JWT).
