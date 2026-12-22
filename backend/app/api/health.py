"""Public health endpoints.

`GET /health` is the container liveness probe; `GET /api/v1/health` exposes the
same dependency summary to the dashboard. Both always return 200 while the API
process is serving, with dependency state reported inside the body.
"""

from __future__ import annotations

import contextlib
from typing import Any, Literal

from fastapi import APIRouter
from redis import Redis
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

from app.core.config import Settings, get_settings

DependencyState = Literal["ok", "unavailable", "not_configured"]

router = APIRouter(tags=["health"])
_engine: Engine | None = None


def _get_engine(settings: Settings) -> Engine:
    global _engine
    if _engine is None:
        connect_args: dict[str, Any] = {}
        if settings.effective_database_url.startswith("mysql"):
            connect_args = {"connect_timeout": 2}
        _engine = create_engine(
            settings.effective_database_url,
            pool_pre_ping=True,
            connect_args=connect_args,
        )
    return _engine


def _check_database(settings: Settings) -> DependencyState:
    if not settings.database_url and not settings.mysql_password:
        return "not_configured"
    try:
        with _get_engine(settings).connect() as connection:
            connection.execute(text("SELECT 1"))
        return "ok"
    except Exception:
        return "unavailable"


def _check_redis(settings: Settings) -> DependencyState:
    if not settings.redis_url:
        return "not_configured"
    client: Redis | None = None
    try:
        client = Redis.from_url(settings.redis_url, socket_connect_timeout=1, socket_timeout=1)
        return "ok" if client.ping() else "unavailable"
    except Exception:
        return "unavailable"
    finally:
        if client is not None:
            with contextlib.suppress(Exception):
                client.close()


def collect_health(settings: Settings) -> dict[str, Any]:
    dependencies: dict[str, DependencyState] = {
        "database": _check_database(settings),
        "redis": _check_redis(settings),
    }
    healthy = all(state in ("ok", "not_configured") for state in dependencies.values())
    return {
        "status": "ok" if healthy else "degraded",
        "service": "api",
        "version": settings.app_version,
        "dependencies": dependencies,
    }


@router.get("/health")
def health() -> dict[str, Any]:
    return collect_health(get_settings())
