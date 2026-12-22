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

## Never
- Commit secrets. Use real malware (use EICAR and synthetic fixtures).
- Execute an attachment outside the sandbox. Mount the Docker socket into any service.
- Modify, delete or send mail in the mailbox (read-only access).
- Fake results, hardcode to pass a test, skip a failing test, or report a stub as done.

## Working loop
pick the next unchecked task → write or update its test → implement → run tests → fix → commit
(`phase-N: message`) → tick the box → note it in PROGRESS.md. A phase is done only when its gate passes.
If blocked on a key or decision, record it under "Blocked" in PROGRESS.md, use a mock behind the same
interface, continue with other work, and ask the user in your next report.
