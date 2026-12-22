# Docker
docker-compose.yml is the starting skeleton; the agent writes the Dockerfiles in backend/, browser/,
sandbox/, frontend/ and may refine compose.
- Networks: core (api, worker, beat, mysql, redis), web (frontend, api), outbound (api, worker), external (browser only).
  browser and worker talk through a narrow link (net "render"). sandbox has no network and uses a
  shared "jobs" volume (file in, JSON result out).
- Volumes: mysql_data, mail_store, jobs, models.
- Every service has a healthcheck; non-root users; multi-stage builds; .dockerignore.
- Migrations run on api start (Alembic). db/schema.sql is the reference for the first migration.
- CPU must work; GPU is an optional compose profile.
Commands: `docker compose up --build`, `docker compose exec api pytest`.
