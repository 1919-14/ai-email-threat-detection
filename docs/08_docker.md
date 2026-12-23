# Docker
docker-compose.yml is the starting skeleton; the agent writes the Dockerfiles in backend/, browser/,
sandbox/, frontend/ and may refine compose.
- Networks: core (api, worker, beat, mysql, redis), web (frontend, api), outbound (api, worker), external (browser only).
  browser and worker talk through a narrow link (net "render"). sandbox has no network and uses a
  shared "jobs" volume (file in, JSON result out).
- Volumes: mysql_data, mail_store, jobs (named volumes) and `./models` bind-mounted read-only at
  `/models` (contains the Git LFS GeoLite2-City database and optional local model weights).
- Sandbox: `network_mode: none`, non-root `sandbox` user, read-only rootfs, tmpfs `/tmp`, `cap_drop: ALL`,
  `no-new-privileges`, 512 MB memory, 128 pids, 1.0 CPU and a per-job wall-clock cap. Jobs are JSON +
  payload files in `/data/jobs/inbox`; results are atomic JSON files in `/data/jobs/results`. The worker
  only parses bytes with the standard library (never executes attachments) and no Docker socket is
  mounted anywhere. `scripts/verify_sandbox_isolation.py` (run in CI) builds the image, processes a
  test job and confirms a network socket fails from inside the container.
- Every service has a healthcheck; non-root users; multi-stage builds; .dockerignore.
- Migrations run on api start (Alembic). db/schema.sql is the reference for the first migration.
- CPU must work; GPU is an optional compose profile.
Commands: `docker compose up --build`, `docker compose exec api pytest`.
