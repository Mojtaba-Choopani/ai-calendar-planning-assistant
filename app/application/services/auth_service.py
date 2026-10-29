
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.application.services.otp_service import (
    OTP_TYPE,
    normalize_phone_number,
)
from app.application.services.session_service import SessionService
from app.core.config import settings
from app.core.security import verify_otp_code
from app.infrastructure.database.models.user import (
    User,
    VerificationCode,
)


class InvalidOtpError(ValueError):
    """Raised when an OTP is invalid, expired, or already consumed."""


class AccountDisabledError(PermissionError):
    """Raised when an authenticated user account is disabled."""


@dataclass(frozen=True)
class AuthResult:
    """Result of successful phone authentication."""

    access_token: str
    refresh_token: str
    expires_in: int
    is_new_user: bool


class AuthService:
    """Verify OTPs and authenticate users."""

    def __init__(self, db: Session) -> None:
        self.db = db

    @staticmethod
    def _now() -> datetime:
        # The current database models use timezone-naive timestamps.
        return datetime.now(timezone.utc).replace(tzinfo=None)

    def verify_and_login(
        self,
        *,
        phone_number: str,
        code: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> AuthResult:
        """Verify an OTP, register or find the user, and create a session."""

        phone_number = normalize_phone_number(phone_number)
        now = self._now()

        try:
            # Lock the selected OTP so concurrent verification attempts
            # cannot consume the same code twice.
            verification = self.db.scalar(
                select(VerificationCode)
                .where(
                    VerificationCode.phone_number == phone_number,
                    VerificationCode.type == OTP_TYPE,
                    VerificationCode.used_at.is_(None),
                    VerificationCode.revoked_at.is_(None),
                )
                .order_by(
                    VerificationCode.created_at.desc(),
                    VerificationCode.id.desc(),
                )
                .limit(1)
                .with_for_update()
            )

            if verification is None:
                raise InvalidOtpError(
                    "Invalid or expired verification code."
                )

            # Expired or exhausted codes cannot be used.
            if (
                verification.expires_at <= now
                or verification.attempts_count >= settings.OTP_MAX_ATTEMPTS
            ):
                verification.revoked_at = now
                self.db.commit()

                raise InvalidOtpError(
                    "Invalid or expired verification code."
                )

            is_valid = verify_otp_code(
                phone_number=phone_number,
                code=code,
                otp_type=OTP_TYPE,
                expected_hash=verification.code_hash,
            )

            if not is_valid:
                verification.attempts_count += 1

                if (
                    verification.attempts_count
                    >= settings.OTP_MAX_ATTEMPTS
                ):
                    verification.revoked_at = now

                # Persist failed attempts before returning an error.
                self.db.commit()

                raise InvalidOtpError(
                    "Invalid or expired verification code."
                )

            # Insert a user if the phone number does not exist.
            # ON CONFLICT prevents duplicate accounts when two requests
            # try to register the same phone number concurrently.
            new_user_id = uuid.uuid4()

            insert_user = (
                pg_insert(User)
                .values(
                    id=new_user_id,
                    phone_number=phone_number,
                    is_active=True,
                    is_phone_verified=True,
                    is_email_verified=False,
                    created_at=now,
                    updated_at=now,
                )
                .on_conflict_do_nothing(
                    index_elements=[User.phone_number]
                )
                .returning(User.id)
            )

            inserted_user_id = self.db.scalar(insert_user)
            is_new_user = inserted_user_id is not None

            if is_new_user:
                user = self.db.get(User, inserted_user_id)
            else:
                user = self.db.scalar(
                    select(User)
                    .where(User.phone_number == phone_number)
                    .with_for_update()
                )

            if user is None:
                raise RuntimeError(
                    "Could not resolve the authenticated user."
                )

            # A valid phone OTP must not reactivate a disabled account.
            if user.is_active is not True:
                verification.used_at = now
                verification.user_id = user.id
                self.db.commit()

                raise AccountDisabledError(
                    "This account cannot sign in."
                )

            # The OTP is now associated with the verified user.
            user.is_phone_verified = True
            user.updated_at = now

            verification.user_id = user.id
            verification.used_at = now

            # SessionService uses flush(), not commit(), so the user,
            # consumed OTP, and session remain in one transaction.
            issued_session = SessionService(self.db).create_session(
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
            )

            self.db.commit()

            return AuthResult(
                access_token=issued_session.access_token,
                refresh_token=issued_session.refresh_token,
                expires_in=issued_session.expires_in,
                is_new_user=is_new_user,
            )

        except SQLAlchemyError:
            self.db.rollback()
            raise

        except Exception:
            self.db.rollback()
            raise
