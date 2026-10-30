
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock
import uuid

import pytest

from app.application.services.session_service import (
    InvalidRefreshTokenError,
    InvalidSessionError,
    SessionService,
)
from app.core.tokens import (
    generate_refresh_token,
    hash_refresh_token,
)


def make_session(*, expires_at=None, revoked_at=None):
    """Create a lightweight session object for unit tests."""

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    session_id = uuid.uuid4()
    user_id = uuid.uuid4()

    refresh_token = generate_refresh_token(
        session_id=session_id,
    )

    session = SimpleNamespace(
        id=session_id,
        user_id=user_id,
        refresh_token_hash=hash_refresh_token(refresh_token),
        expires_at=expires_at or now + timedelta(days=30),
        revoked_at=revoked_at,
        created_at=now,
        updated_at=now,
    )

    return session, refresh_token


def test_refresh_rotates_refresh_token():
    session, old_token = make_session()

    user = SimpleNamespace(
        id=session.user_id,
        is_active=True,
    )

    db = MagicMock()
    db.scalar.return_value = session
    db.get.return_value = user

    result = SessionService(db).refresh_session(
        refresh_token=old_token,
    )

    assert result.session_id == session.id
    assert result.refresh_token != old_token
    assert session.refresh_token_hash == hash_refresh_token(
        result.refresh_token
    )
    assert result.expires_in > 0
    db.commit.assert_called_once()


def test_old_refresh_token_cannot_be_reused():
    session, old_token = make_session()

    user = SimpleNamespace(
        id=session.user_id,
        is_active=True,
    )

    db = MagicMock()
    db.scalar.return_value = session
    db.get.return_value = user

    service = SessionService(db)

    result = service.refresh_session(
        refresh_token=old_token,
    )

    with pytest.raises(InvalidRefreshTokenError):
        service.refresh_session(
            refresh_token=old_token,
        )

    assert session.refresh_token_hash == hash_refresh_token(
        result.refresh_token
    )
    db.rollback.assert_called_once()


def test_malformed_refresh_token_is_rejected():
    db = MagicMock()

    with pytest.raises(InvalidRefreshTokenError):
        SessionService(db).refresh_session(
            refresh_token="invalid-token",
        )

    db.scalar.assert_not_called()


def test_expired_session_cannot_be_refreshed():
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    session, old_token = make_session(
        expires_at=now - timedelta(seconds=1),
    )

    db = MagicMock()
    db.scalar.return_value = session

    with pytest.raises(InvalidRefreshTokenError):
        SessionService(db).refresh_session(
            refresh_token=old_token,
        )

    db.commit.assert_not_called()
    db.rollback.assert_called_once()


def test_revoked_session_cannot_be_refreshed():
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    session, old_token = make_session(
        revoked_at=now,
    )

    db = MagicMock()
    db.scalar.return_value = session

    with pytest.raises(InvalidRefreshTokenError):
        SessionService(db).refresh_session(
            refresh_token=old_token,
        )

    db.commit.assert_not_called()


def test_logout_revokes_only_the_requested_session():
    session, _ = make_session()

    db = MagicMock()
    db.scalar.return_value = session

    SessionService(db).revoke_session(
        user_id=session.user_id,
        session_id=session.id,
    )

    assert session.revoked_at is not None
    assert session.updated_at is not None
    db.commit.assert_called_once()


def test_logout_rejects_missing_session():
    db = MagicMock()
    db.scalar.return_value = None

    with pytest.raises(InvalidSessionError):
        SessionService(db).revoke_session(
            user_id=uuid.uuid4(),
            session_id=uuid.uuid4(),
        )

    db.commit.assert_not_called()
    db.rollback.assert_called_once()
