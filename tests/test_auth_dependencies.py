
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock
import uuid

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

from app.api.dependencies import get_current_user
from app.core.tokens import create_access_token
from app.infrastructure.database.models.user import User, UserSession


def build_auth_context(
    *,
    revoked_at=None,
    expires_at=None,
    is_active=True,
    session_user_id=None,
):
    """Build a mocked database and authentication credentials."""

    user_id = uuid.uuid4()
    session_id = uuid.uuid4()

    token = create_access_token(
        user_id=user_id,
        session_id=session_id,
    )

    now = datetime.now(timezone.utc).replace(tzinfo=None)

    user = SimpleNamespace(
        id=user_id,
        is_active=is_active,
    )

    session = SimpleNamespace(
        id=session_id,
        user_id=session_user_id or user_id,
        revoked_at=revoked_at,
        expires_at=expires_at or now + timedelta(minutes=10),
    )

    db = MagicMock()

    def mock_get(model, identity):
        if model is UserSession and identity == session_id:
            return session

        if model is User and identity == user_id:
            return user

        return None

    db.get.side_effect = mock_get

    credentials = HTTPAuthorizationCredentials(
        scheme="Bearer",
        credentials=token,
    )

    return user, session, credentials, db


def assert_unauthorized(credentials, db):
    with pytest.raises(HTTPException) as exc_info:
        get_current_user(
            credentials=credentials,
            db=db,
        )

    assert exc_info.value.status_code == 401


def test_active_user_with_valid_session_is_authenticated():
    user, _, credentials, db = build_auth_context()

    result = get_current_user(
        credentials=credentials,
        db=db,
    )

    assert result is user
    assert db.get.call_count == 2


def test_missing_credentials_are_rejected():
    db = MagicMock()

    assert_unauthorized(
        credentials=None,
        db=db,
    )

    db.get.assert_not_called()


def test_invalid_token_is_rejected():
    db = MagicMock()

    credentials = HTTPAuthorizationCredentials(
        scheme="Bearer",
        credentials="invalid-token",
    )

    assert_unauthorized(credentials, db)
    db.get.assert_not_called()


def test_revoked_session_is_rejected():
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    _, _, credentials, db = build_auth_context(
        revoked_at=now,
    )

    assert_unauthorized(credentials, db)


def test_expired_session_is_rejected():
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    _, _, credentials, db = build_auth_context(
        expires_at=now - timedelta(seconds=1),
    )

    assert_unauthorized(credentials, db)


def test_inactive_user_is_rejected():
    _, _, credentials, db = build_auth_context(
        is_active=False,
    )

    assert_unauthorized(credentials, db)


def test_session_belonging_to_another_user_is_rejected():
    _, _, credentials, db = build_auth_context(
        session_user_id=uuid.uuid4(),
    )

    assert_unauthorized(credentials, db)
