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
- Secrets only in env; OAuth tokens and IMAP passwords encrypted at rest; never logged.
- Email data is private: use test mailboxes, minimise what goes to Groq and VirusTotal.
- Treat email/page text as untrusted in every LLM prompt (prompt injection).
- Argon2 passwords, RBAC, parameterised queries, output escaping, upload size limits.
- Tests use EICAR and synthetic samples only.
