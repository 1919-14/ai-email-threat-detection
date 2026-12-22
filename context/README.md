# Email Threat Platform: Agent Handoff Pack
AI-Powered Email Threat Detection, Geolocation and Forensic Intelligence Platform
IIST Indore, Dept. of AI & ML, minor project. Guide: Ms. Payal Sachdeva.
Team: V S S K Sai Narayana, Sujeet Sahni, Sujeet Jaiswal.

## How to use
1. Unzip into an empty folder and `git init`.
2. Get keys: Groq (console.groq.com), VirusTotal, Google OAuth client (Gmail) or an IMAP app password.
3. `cp .env.example .env` and fill it. Never commit `.env`.
4. Open your coding agent in this folder and paste the contents of `MASTER_PROMPT.md`.

## Map
| File | Purpose |
|---|---|
| MASTER_PROMPT.md | The prompt you give the agent |
| AGENTS.md | Standing rules and decision authority |
| TASKS.md | Top-level phase list with gates |
| PROGRESS.md / DECISIONS.md | Agent's state and decision log |
| tasks/ | Per-phase checklists and tests |
| docs/01..11 | Context, architecture, DB, modules, API, stack, security, Docker, plan, acceptance, testing |
| docs/diagrams/ | All project diagrams |
| db/schema.sql | MySQL schema |

The repository holds the design and plan only. The agent writes the application code, including Dockerfiles.
