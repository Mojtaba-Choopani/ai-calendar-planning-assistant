
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock
import uuid

import pytest
from fastapi.testclient import TestClient

from app.api.dependencies import get_current_user
from app.api.routes import auth as auth_routes
from app.application.services.session_service import (
    InvalidRefreshTokenError,
)
from app.core.tokens import create_access_token
from app.infrastructure.database.dependency import get_db
from app.infrastructure.database.models.user import User
from app.main import app


@pytest.fixture
def client():
    """Create an isolated FastAPI test client."""

    app.dependency_overrides.clear()

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


def make_user() -> User:
    """Create an unsaved user object for API tests."""

    now = datetime.now(timezone.utc).replace(tzinfo=None)

    return User(
        id=uuid.uuid4(),
        phone_number="+989120000000",
        email=None,
        first_name="Test",
        last_name="User",
        is_active=True,
        is_phone_verified=True,
        is_email_verified=False,
        created_at=now,
        updated_at=now,
    )


def test_get_current_user_endpoint(client):
    user = make_user()

    app.dependency_overrides[get_current_user] = lambda: user

    response = client.get("/api/v1/users/me")

    assert response.status_code == 200

    data = response.json()

    assert data["id"] == str(user.id)
    assert data["phone_number"] == user.phone_number
    assert data["is_active"] is True
    assert "password_hash" not in data


def test_protected_endpoint_rejects_missing_token(client):
    db = MagicMock()

    app.dependency_overrides[get_db] = lambda: db

    response = client.get("/api/v1/users/me")

    assert response.status_code == 401
    assert response.json()["detail"] == (
        "Invalid or expired access token."
    )

    db.get.assert_not_called()


def test_protected_endpoint_rejects_invalid_token(client):
    db = MagicMock()

    app.dependency_overrides[get_db] = lambda: db

    response = client.get(
        "/api/v1/users/me",
        headers={
            "Authorization": "Bearer invalid-token"
        },
    )

    assert response.status_code == 401
    db.get.assert_not_called()


def test_refresh_endpoint_returns_new_tokens(
    client,
    monkeypatch,
):
    db = MagicMock()
    app.dependency_overrides[get_db] = lambda: db

    service = MagicMock()

    service.refresh_session.return_value = SimpleNamespace(
        access_token="new-access-token",
        refresh_token="new-refresh-token",
        expires_in=900,
    )

    monkeypatch.setattr(
        auth_routes,
        "SessionService",
        lambda db: service,
    )

    response = client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": "r" * 64,
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["access_token"] == "new-access-token"
    assert data["refresh_token"] == "new-refresh-token"
    assert data["token_type"] == "bearer"
    assert data["expires_in"] == 900

    service.refresh_session.assert_called_once_with(
        refresh_token="r" * 64
    )


def test_refresh_endpoint_rejects_invalid_token(
    client,
    monkeypatch,
):
    db = MagicMock()
    app.dependency_overrides[get_db] = lambda: db

    service = MagicMock()

    service.refresh_session.side_effect = (
        InvalidRefreshTokenError("Invalid refresh token.")
    )

    monkeypatch.setattr(
        auth_routes,
        "SessionService",
        lambda db: service,
    )

    response = client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": "r" * 64,
        },
    )

    assert response.status_code == 401
    assert response.json()["detail"] == (
        "Invalid or expired refresh token."
    )


def test_logout_endpoint_revokes_current_session(
    client,
    monkeypatch,
):
    user = make_user()
    session_id = uuid.uuid4()

    db = MagicMock()

    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_db] = lambda: db

    service = MagicMock()

    monkeypatch.setattr(
        auth_routes,
        "SessionService",
        lambda db: service,
    )

    access_token = create_access_token(
        user_id=user.id,
        session_id=session_id,
    )

    response = client.post(
        "/api/v1/auth/logout",
        headers={
            "Authorization": f"Bearer {access_token}"
        },
    )

    assert response.status_code == 200
    assert response.json()["message"] == (
        "Successfully logged out."
    )

    service.revoke_session.assert_called_once_with(
        user_id=user.id,
        session_id=session_id,
    )


def test_logout_endpoint_rejects_missing_token(client):
    user = make_user()

    app.dependency_overrides[get_current_user] = lambda: user

    response = client.post("/api/v1/auth/logout")

    assert response.status_code == 401
