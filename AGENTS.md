# Rules for the coding agent

## Read order
docs/01 → 02 → 03 → 04 → 07 → 09 → TASKS.md → PROGRESS.md. Diagrams are in docs/diagrams/.

## Source of truth (when things conflict)
1. docs/07_security.md  2. docs/10_acceptance_criteria.md  3. other docs/  4. db/schema.sql  5. diagrams and slides.
`05_er_conceptual.png` is background only. `06_er_canonical.png` + db/schema.sql are canonical.

## You MAY decide alone (log in DECISIONS.md)
- Libraries, internal structure, refactors, indexes, extra columns/tables via Alembic migration.
- Better detection heuristics, models, UI, performance, tests, developer tooling.
- Small improvements that serve the objectives in docs/01, after the current phase gate passes.

## You MUST ask first
- Removing or replacing an objective, a module, MySQL, Laya or Groq.
- Anything paid. Anything that sends email content to a new third party.
- Weakening any rule in docs/07, or lowering an acceptance threshold.
- Destructive actions on data, or on anything outside this repository.

## Approved Phase 9 policy (2026-12-23, owner-approved; see DECISIONS.md and docs/07_security.md)
- Roles are `admin` (SOC role: global dashboard/admin APIs) and `user` (own mailbox, emails, reports and
  Special Queue allowlist only). The old `analyst` role was removed and existing rows migrate to `user`.
- Mailbox access: users may explicitly permit Gmail scopes `gmail.modify`, `gmail.labels`, `gmail.send`
  strictly for user-permitted mailbox actions (AI-* labels, quarantine/priority moves, mark spam, explicit
  compose/reply send). Permanent delete/trash (`messages.delete`, trash purge) and background/auto-sending
  without explicit user action remain forbidden. Legacy IMAP/Gmail-read connectors stay read-only.
- Email content remains private; list/select endpoints are scoped to the owning user, and admin/SOC access
  is explicit. OAuth tokens and secrets stay encrypted at rest and never appear in API/UI/logs.

## Never
- Commit secrets. Use real malware (use EICAR and synthetic fixtures).
- Execute an attachment outside the sandbox. Mount the Docker socket into any service.
- Permanently delete/trash mail, or send/auto-send mail without an explicit user action (see approved policy).
- Fake results, hardcode to pass a test, skip a failing test, or report a stub as done.

## Working loop
pick the next unchecked task → write or update its test → implement → run tests → fix → commit
(`phase-N: message`) → tick the box → note it in PROGRESS.md. A phase is done only when its gate passes.
If blocked on a key or decision, record it under "Blocked" in PROGRESS.md, use a mock behind the same
interface, continue with other work, and ask the user in your next report.
