from __future__ import annotations

from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import pytest
from app.api.deps import require_admin, require_user
from app.core.config import get_settings
from app.core.security import create_access_token, hash_password
from app.db.base import get_db
from app.db.models import Analyst
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session


def make_user(
    session: Session,
    email: str,
    password: str,
    role: str,
    name: str = "Test User",
) -> Analyst:
    user = Analyst(name=name, email=email, role=role, password_hash=hash_password(password))
    session.add(user)
    session.flush()
    return user


def auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_login_success_returns_token_and_user(api_client: TestClient, db_session: Session) -> None:
    user = make_user(db_session, "analyst@example.com", "s3cret-pass", "user", name="Asha")

    response = api_client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.com", "password": "s3cret-pass"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["user"] == {
        "analyst_id": user.analyst_id,
        "name": "Asha",
        "email": "analyst@example.com",
        "role": "user",
    }
    assert "s3cret-pass" not in response.text
    assert user.password_hash not in response.text

    me = api_client.get("/api/v1/auth/me", headers=auth_header(body["access_token"]))
    assert me.status_code == 200
    assert me.json() == body["user"]


def test_login_is_case_insensitive_for_email(api_client: TestClient, db_session: Session) -> None:
    make_user(db_session, "analyst@example.com", "right-password", "user")

    response = api_client.post(
        "/api/v1/auth/login",
        json={"email": "ANALYST@Example.com", "password": "right-password"},
    )

    assert response.status_code == 200
    assert response.json()["user"]["email"] == "analyst@example.com"


def test_login_accepts_local_demo_domain(api_client: TestClient, db_session: Session) -> None:
    make_user(db_session, "analyst@aetd.local", "demo-password", "user", name="Demo User")

    response = api_client.post(
        "/api/v1/auth/login",
        json={"email": "Analyst@AETD.local", "password": "demo-password"},
    )

    assert response.status_code == 200, response.text
    assert response.json()["user"]["email"] == "analyst@aetd.local"


def test_login_rejects_wrong_password_and_unknown_user(
    api_client: TestClient, db_session: Session
) -> None:
    make_user(db_session, "analyst@example.com", "right-password", "user")

    wrong_password = api_client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.com", "password": "wrong-password"},
    )
    unknown_user = api_client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.com", "password": "right-password"},
    )

    assert wrong_password.status_code == 401
    assert unknown_user.status_code == 401
    assert wrong_password.json()["detail"] == "Invalid email or password"
    assert unknown_user.json()["detail"] == "Invalid email or password"
    assert wrong_password.headers["www-authenticate"] == "Bearer"


def test_login_validates_request_body(api_client: TestClient) -> None:
    bad_email = api_client.post(
        "/api/v1/auth/login",
        json={"email": "not-an-email", "password": "password"},
    )
    empty_password = api_client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.com", "password": ""},
    )

    assert bad_email.status_code == 422
    assert empty_password.status_code == 422


def test_me_requires_valid_token(api_client: TestClient, db_session: Session) -> None:
    user = make_user(db_session, "analyst@example.com", "password", "user")

    missing = api_client.get("/api/v1/auth/me")
    assert missing.status_code == 401
    assert missing.headers["www-authenticate"] == "Bearer"

    garbage = api_client.get("/api/v1/auth/me", headers=auth_header("not-a-token"))
    assert garbage.status_code == 401

    expired_token = create_access_token(
        user.analyst_id, user.role, expires_delta=timedelta(seconds=-10)
    )
    expired = api_client.get("/api/v1/auth/me", headers=auth_header(expired_token))
    assert expired.status_code == 401

    ghost_token = create_access_token(999_999, "admin")
    ghost = api_client.get("/api/v1/auth/me", headers=auth_header(ghost_token))
    assert ghost.status_code == 401

    non_bearer = api_client.get("/api/v1/auth/me", headers={"Authorization": "Basic dXNlcjpwYXNz"})
    assert non_bearer.status_code == 401


def test_login_returns_503_when_jwt_secret_missing(
    api_client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_user(db_session, "analyst@example.com", "password", "user")
    monkeypatch.setenv("JWT_SECRET", "")
    get_settings.cache_clear()

    response = api_client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@example.com", "password": "password"},
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "Authentication is not configured"


@pytest.fixture
def rbac_client(db_session: Session) -> Iterator[TestClient]:
    test_app = FastAPI()

    @test_app.get("/admin")
    def admin_route(user: Analyst = Depends(require_admin)) -> dict[str, Any]:
        return {"email": user.email, "role": user.role}

    @test_app.get("/any")
    def any_route(user: Analyst = Depends(require_user)) -> dict[str, Any]:
        return {"email": user.email, "role": user.role}

    def _override_get_db() -> Iterator[Session]:
        yield db_session

    test_app.dependency_overrides[get_db] = _override_get_db
    with TestClient(test_app) as test_client:
        yield test_client


def test_role_dependencies_enforce_rbac(rbac_client: TestClient, db_session: Session) -> None:
    admin = make_user(db_session, "admin@example.com", "password", "admin")
    analyst = make_user(db_session, "analyst@example.com", "password", "user")

    assert rbac_client.get("/admin").status_code == 401
    assert rbac_client.get("/any").status_code == 401

    analyst_token = create_access_token(analyst.analyst_id, "user")
    assert rbac_client.get("/admin", headers=auth_header(analyst_token)).status_code == 403
    any_response = rbac_client.get("/any", headers=auth_header(analyst_token))
    assert any_response.status_code == 200
    assert any_response.json() == {"email": "analyst@example.com", "role": "user"}

    admin_token = create_access_token(admin.analyst_id, "admin")
    admin_response = rbac_client.get("/admin", headers=auth_header(admin_token))
    assert admin_response.status_code == 200
    assert admin_response.json() == {"email": "admin@example.com", "role": "admin"}
    assert rbac_client.get("/any", headers=auth_header(admin_token)).status_code == 200


def test_role_claim_is_not_trusted_over_database_role(
    rbac_client: TestClient, db_session: Session
) -> None:
    analyst = make_user(db_session, "analyst@example.com", "password", "user")
    forged_admin_claim = create_access_token(analyst.analyst_id, "admin")

    response = rbac_client.get("/admin", headers=auth_header(forged_admin_claim))

    assert response.status_code == 403
