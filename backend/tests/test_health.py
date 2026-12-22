from __future__ import annotations

from app.api import health
from fastapi.testclient import TestClient


def test_root_health_returns_200(client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(health, "_check_database", lambda _settings: "ok")
    monkeypatch.setattr(health, "_check_redis", lambda _settings: "ok")

    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "api"
    assert body["dependencies"] == {"database": "ok", "redis": "ok"}


def test_versioned_health_matches_root(client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(health, "_check_database", lambda _settings: "ok")
    monkeypatch.setattr(health, "_check_redis", lambda _settings: "ok")

    root = client.get("/health")
    versioned = client.get("/api/v1/health")

    assert versioned.status_code == 200
    assert versioned.json() == root.json()


def test_health_reports_degraded_when_dependency_unavailable(
    client: TestClient, monkeypatch
) -> None:
    monkeypatch.setattr(health, "_check_database", lambda _settings: "unavailable")
    monkeypatch.setattr(health, "_check_redis", lambda _settings: "ok")

    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "degraded"
    assert body["dependencies"]["database"] == "unavailable"


def test_health_treats_not_configured_as_ok(client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(health, "_check_database", lambda _settings: "not_configured")
    monkeypatch.setattr(health, "_check_redis", lambda _settings: "not_configured")

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_openapi_docs_available(client: TestClient) -> None:
    response = client.get("/api/openapi.json")
    assert response.status_code == 200
    assert "/health" in response.json()["paths"]


def test_root_endpoint(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["service"] == "api"
