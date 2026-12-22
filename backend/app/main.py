"""FastAPI application factory."""

from __future__ import annotations

import logging

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from app.api import health
from app.api.router import api_router
from app.core.config import get_settings
from app.core.logging import configure_logging

logger = logging.getLogger(__name__)


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)

    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    application.include_router(health.router)
    application.include_router(api_router, prefix="/api/v1")

    @application.get("/", include_in_schema=False)
    def root() -> JSONResponse:
        return JSONResponse(
            {
                "service": "api",
                "version": settings.app_version,
                "health": "/health",
                "api": "/api/v1",
            }
        )

    logger.info(
        "api_started",
        extra={
            "version": settings.app_version,
            "environment": settings.app_env,
            "configured_secrets": settings.configured_secret_names(),
        },
    )
    return application


app = create_app()
