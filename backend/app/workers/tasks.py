"""Celery tasks. Phase 0 only provides a connectivity probe."""

from __future__ import annotations

from app.workers.celery_app import celery_app


@celery_app.task(name="app.workers.tasks.ping")
def ping() -> str:
    return "pong"
