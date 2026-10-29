
from datetime import datetime, timezone
from uuid import UUID

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.tokens import (
    TokenValidationError,
    decode_access_token,
)
from app.infrastructure.database.dependency import get_db
from app.infrastructure.database.models.user import User, UserSession


bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(
        bearer_scheme
    ),
    db: Session = Depends(get_db),
) -> User:
    """Authenticate a request and return its active user."""

    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired access token.",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if credentials is None or credentials.scheme.lower() != "bearer":
        raise unauthorized

    try:
        claims = decode_access_token(credentials.credentials)
        user_id = UUID(claims["sub"])
        session_id = UUID(claims["sid"])
    except (TokenValidationError, ValueError, KeyError, TypeError):
        raise unauthorized from None

    user_session = db.get(UserSession, session_id)

    if (
        user_session is None
        or user_session.user_id != user_id
        or user_session.revoked_at is not None
    ):
        raise unauthorized

    now = datetime.now(timezone.utc).replace(tzinfo=None)

    if user_session.expires_at <= now:
        raise unauthorized

    user = db.get(User, user_id)

    if user is None or user.is_active is not True:
        raise unauthorized

    return user
