
import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

from app.core.config import settings


class TokenValidationError(ValueError):
    """Raised when an access token is invalid or expired."""


def create_access_token(*, user_id: uuid.UUID | str,session_id: uuid.UUID | str,) -> str:
    """Create a signed JWT access token for a user."""

    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(user_id),
        "sid": str(session_id),
        "iss": settings.JWT_ISSUER,
        "aud": settings.JWT_AUDIENCE,
        "iat": now,
        "exp": now + timedelta(
            seconds=settings.ACCESS_TOKEN_EXPIRE_SECONDS
        ),
        "jti": secrets.token_urlsafe(16),
        "token_type": "access",
    }

    return jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )


def decode_access_token(token: str) -> dict[str, Any]:
    """Validate a JWT and return its claims."""

    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
            issuer=settings.JWT_ISSUER,
            audience=settings.JWT_AUDIENCE,
            options={
                "require": [
                    "sub",
                    "sid",
                    "iss",
                    "aud",
                    "iat",
                    "exp",
                    "jti",
                    "token_type",
                ],
            },
        )

        if payload.get("token_type") != "access":
            raise TokenValidationError("Invalid access token")

        # Ensure the subject contains a valid user UUID.
        uuid.UUID(payload["sub"])
        uuid.UUID(payload["sid"])

        return payload

    except (jwt.InvalidTokenError, ValueError, TypeError, KeyError):
        raise TokenValidationError(
            "Invalid or expired access token"
        ) from None



def generate_refresh_token(*, session_id: uuid.UUID | str) -> str:
    """Generate a secure refresh token bound to a session."""

    return f"{session_id}.{secrets.token_urlsafe(48)}"


def hash_refresh_token(token: str) -> str:
    """Hash a refresh token before storing it in the database."""

    return hashlib.sha256(token.encode("utf-8")).hexdigest()