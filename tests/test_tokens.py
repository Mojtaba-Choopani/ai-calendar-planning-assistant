
from datetime import datetime, timedelta, timezone
import secrets
import uuid

import jwt
import pytest

from app.core.config import settings
from app.core.tokens import (
    TokenValidationError,
    create_access_token,
    decode_access_token,
)


def _encode_test_token(**overrides) -> str:
    """Create a signed JWT for negative validation tests."""

    now = datetime.now(timezone.utc)

    claims = {
        "sub": str(uuid.uuid4()),
        "sid": str(uuid.uuid4()),
        "iss": settings.JWT_ISSUER,
        "aud": settings.JWT_AUDIENCE,
        "iat": now,
        "exp": now + timedelta(minutes=5),
        "jti": secrets.token_urlsafe(16),
        "token_type": "access",
    }
    claims.update(overrides)

    return jwt.encode(
        claims,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )


def test_access_token_round_trip() -> None:
    user_id = uuid.uuid4()
    session_id = uuid.uuid4()

    token = create_access_token(
        user_id=user_id,
        session_id=session_id,
    )
    claims = decode_access_token(token)

    assert claims["sub"] == str(user_id)
    assert claims["sid"] == str(session_id)
    assert claims["token_type"] == "access"


def test_malformed_token_is_rejected() -> None:
    with pytest.raises(TokenValidationError):
        decode_access_token("invalid-token")


def test_expired_token_is_rejected() -> None:
    now = datetime.now(timezone.utc)

    token = _encode_test_token(
        iat=now - timedelta(minutes=10),
        exp=now - timedelta(seconds=1),
    )

    with pytest.raises(TokenValidationError):
        decode_access_token(token)


def test_wrong_signature_is_rejected() -> None:
    now = datetime.now(timezone.utc)

    claims = {
        "sub": str(uuid.uuid4()),
        "sid": str(uuid.uuid4()),
        "iss": settings.JWT_ISSUER,
        "aud": settings.JWT_AUDIENCE,
        "iat": now,
        "exp": now + timedelta(minutes=5),
        "jti": secrets.token_urlsafe(16),
        "token_type": "access",
    }

    token = jwt.encode(
        claims,
        secrets.token_urlsafe(48),
        algorithm=settings.JWT_ALGORITHM,
    )

    with pytest.raises(TokenValidationError):
        decode_access_token(token)


def test_wrong_token_type_is_rejected() -> None:
    token = _encode_test_token(token_type="refresh")

    with pytest.raises(TokenValidationError):
        decode_access_token(token)


def test_invalid_user_id_is_rejected() -> None:
    token = _encode_test_token(sub="not-a-uuid")

    with pytest.raises(TokenValidationError):
        decode_access_token(token)
