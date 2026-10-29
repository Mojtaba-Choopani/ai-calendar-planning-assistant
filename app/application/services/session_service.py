
import hmac
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.tokens import (
    create_access_token,
    generate_refresh_token,
    hash_refresh_token,
)
from app.infrastructure.database.models.user import User, UserSession


class InvalidRefreshTokenError(ValueError):
    """Raised when a refresh token is invalid, expired, or revoked."""

class InvalidSessionError(ValueError):
    """Raised when a session cannot be found or is already revoked."""


@dataclass(frozen=True)
class IssuedSession:
    """Tokens returned after creating or refreshing a session."""

    access_token: str
    refresh_token: str
    expires_in: int
    session_id: uuid.UUID


class SessionService:
    """Manage user sessions and authentication tokens."""

    def __init__(self, db: Session) -> None:
        self.db = db

    @staticmethod
    def _now() -> datetime:
        return datetime.now(timezone.utc).replace(tzinfo=None)

    def create_session(
        self,
        *,
        user_id: uuid.UUID,
        ip_address: str | None = None,
        user_agent: str | None = None,
        device_name: str | None = None,
        device_type: str | None = None,
    ) -> IssuedSession:
        """Create a session inside the caller's transaction."""

        now = self._now()
        session_id = uuid.uuid4()

        refresh_token = generate_refresh_token(
            session_id=session_id,
        )

        user_session = UserSession(
            id=session_id,
            user_id=user_id,
            refresh_token_hash=hash_refresh_token(refresh_token),
            device_name=device_name,
            device_type=device_type,
            ip_address=ip_address,
            user_agent=user_agent,
            expires_at=now + timedelta(
                seconds=settings.REFRESH_TOKEN_EXPIRE_SECONDS
            ),
            revoked_at=None,
            created_at=now,
            updated_at=now,
        )

        self.db.add(user_session)
        self.db.flush()

        access_token = create_access_token(
            user_id=user_id,
            session_id=session_id,
        )

        return IssuedSession(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=settings.ACCESS_TOKEN_EXPIRE_SECONDS,
            session_id=session_id,
        )

    def refresh_session(
        self,
        *,
        refresh_token: str,
    ) -> IssuedSession:
        """Rotate a refresh token and issue a new access token."""

        try:
            session_part, secret_part = refresh_token.split(".", 1)

            if not secret_part:
                raise ValueError("Missing refresh-token secret.")

            session_id = uuid.UUID(session_part)

        except (ValueError, AttributeError):
            raise InvalidRefreshTokenError(
                "Invalid refresh token."
            ) from None

        try:
            user_session = self.db.scalar(
                select(UserSession)
                .where(UserSession.id == session_id)
                .with_for_update()
            )

            if (
                user_session is None
                or user_session.revoked_at is not None
            ):
                raise InvalidRefreshTokenError(
                    "Invalid refresh token."
                )

            now = self._now()

            if user_session.expires_at <= now:
                raise InvalidRefreshTokenError(
                    "Invalid refresh token."
                )

            presented_hash = hash_refresh_token(refresh_token)

            if not hmac.compare_digest(
                user_session.refresh_token_hash,
                presented_hash,
            ):
                # A previously rotated token is no longer valid.
                # Do not revoke the session merely because an arbitrary
                # incorrect token was presented.
                raise InvalidRefreshTokenError(
                    "Invalid refresh token."
                )

            user = self.db.get(User, user_session.user_id)

            if user is None or user.is_active is not True:
                user_session.revoked_at = now
                user_session.updated_at = now
                self.db.commit()

                raise InvalidRefreshTokenError(
                    "Invalid refresh token."
                )

            new_refresh_token = generate_refresh_token(
                session_id=user_session.id,
            )

            # Rotate the stored hash. The previous raw token is not
            # stored and cannot be used for another successful refresh.
            user_session.refresh_token_hash = hash_refresh_token(
                new_refresh_token
            )
            user_session.updated_at = now

            access_token = create_access_token(
                user_id=user.id,
                session_id=user_session.id,
            )

            self.db.commit()

            return IssuedSession(
                access_token=access_token,
                refresh_token=new_refresh_token,
                expires_in=settings.ACCESS_TOKEN_EXPIRE_SECONDS,
                session_id=user_session.id,
            )

        except SQLAlchemyError:
            self.db.rollback()
            raise

        except Exception:
            self.db.rollback()
            raise

    def revoke_session(
        self,
        *,
        user_id: uuid.UUID,
        session_id: uuid.UUID,
    ) -> None:
        """Revoke a specific session belonging to the given user."""

        try:
            user_session = self.db.scalar(
                select(UserSession)
                .where(
                    UserSession.id == session_id,
                    UserSession.user_id == user_id,
                )
                .with_for_update()
            )

            if (
                user_session is None
                or user_session.revoked_at is not None
            ):
                raise InvalidSessionError("Invalid session.")

            now = self._now()

            user_session.revoked_at = now
            user_session.updated_at = now

            self.db.commit()

        except Exception:
            self.db.rollback()
            raise