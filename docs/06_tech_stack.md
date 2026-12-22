# Tech stack
| Layer | Choice |
|---|---|
| Language | Python 3.12 (confirm ML wheel support), TypeScript |
| API | FastAPI, Pydantic v2, Uvicorn |
| DB | MySQL 8.4 LTS, SQLAlchemy 2, Alembic |
| Jobs | Celery + Redis |
| ML | PyTorch, Laya, scikit-learn baseline |
| LLM | Groq (groq SDK): openai/gpt-oss-120b, openai/gpt-oss-20b (configurable) |
| Mail | google-api-python-client, imaplib / IMAPClient |
| Web | Playwright (Chromium), BeautifulSoup, dnspython, tldextract |
| Files | python-magic, Pillow, oletools, pypdf, yara-python |
| Intel | VirusTotal v3, GeoLite2, RDAP |
| Frontend | React + Vite + Tailwind, Leaflet |
| Quality | pytest, ruff, mypy, Vitest, Playwright e2e, GitHub Actions |
| Deploy | Docker Compose |
Pin versions at build time.
