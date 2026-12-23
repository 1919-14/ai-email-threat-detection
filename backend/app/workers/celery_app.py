"""Celery application shared by worker and beat.

Import path used by Docker Compose: ``app.workers.celery_app``. Beat runs a
periodic sync fan-out over all active mail accounts.
"""

from __future__ import annotations

from datetime import timedelta

from celery import Celery

from app.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "email_threat",
    broker=settings.redis_url,
    backend=settings.redis_url,
    include=["app.workers.tasks"],
)

celery_app.conf.update(
    timezone="UTC",
    enable_utc=True,
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_track_started=True,
    worker_hijack_root_logger=False,
    broker_connection_retry_on_startup=True,
    task_publish_retry=False,
    beat_schedule={
        "sync-mailboxes": {
            "task": "app.workers.tasks.sync_all_accounts",
            "schedule": timedelta(minutes=max(1, settings.sync_interval_minutes)),
        },
        "renew-gmail-watches": {
            "task": "app.workers.tasks.renew_gmail_watches",
            "schedule": timedelta(hours=6),
        },
    },
)

# Celery's `-A app.workers.celery_app` looks for an attribute called `app` first.
app = celery_app
