
import logging
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.application.ports.sms_provider import SmsProvider
from app.core.config import settings
from app.core.security import generate_otp_code, hash_otp_code
from app.infrastructure.database.models.user import (
    User,
    VerificationCode,
)


logger = logging.getLogger(__name__)

OTP_TYPE = "phone_auth"


class InvalidPhoneNumberError(ValueError):
    """Raised when a phone number is not in supported E.164 format."""


class OtpRequestThrottledError(Exception):
    """Raised when an OTP request exceeds configured rate limits."""


class OtpDeliveryFailedError(Exception):
    """Raised when the SMS provider fails to deliver an OTP."""


def normalize_phone_number(phone_number: str) -> str:
    """Normalize common phone-number formatting to E.164-like form."""

    digits_translation = str.maketrans(
        "۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩",
        "01234567890123456789",
    )

    normalized = phone_number.translate(digits_translation).strip()
    normalized = re.sub(r"[\s().-]", "", normalized)

    if not re.fullmatch(r"\+[1-9]\d{7,14}", normalized):
        raise InvalidPhoneNumberError(
            "Phone number must use international format, e.g. +989120000000."
        )

    return normalized


class OtpService:
    """Application service for requesting phone verification codes."""

    def __init__(
        self,
        *,
        db: Session,
        sms_provider: SmsProvider,
    ) -> None:
        self.db = db
        self.sms_provider = sms_provider

    @staticmethod
    def _now() -> datetime:
        # Database columns currently use timezone-naive timestamps.
        return datetime.now(timezone.utc).replace(tzinfo=None)

    def request_code(self, phone_number: str) -> None:
        """Create and send an OTP without revealing account existence."""

        phone_number = normalize_phone_number(phone_number)
        now = self._now()

        window_start = now - timedelta(
            seconds=settings.OTP_REQUEST_WINDOW_SECONDS
        )

        request_count = self.db.scalar(
            select(func.count(VerificationCode.id)).where(
                VerificationCode.phone_number == phone_number,
                VerificationCode.type == OTP_TYPE,
                VerificationCode.created_at >= window_start,
            )
        ) or 0

        latest_request_at = self.db.scalar(
            select(VerificationCode.created_at)
            .where(
                VerificationCode.phone_number == phone_number,
                VerificationCode.type == OTP_TYPE,
            )
            .order_by(VerificationCode.created_at.desc())
            .limit(1)
        )

        if latest_request_at is not None:
            cooldown_elapsed = (
                now - latest_request_at
            ).total_seconds()

            if cooldown_elapsed < settings.OTP_RESEND_COOLDOWN_SECONDS:
                raise OtpRequestThrottledError

        if request_count >= settings.OTP_MAX_REQUESTS_PER_WINDOW:
            raise OtpRequestThrottledError

        user = self.db.scalar(
            select(User).where(User.phone_number == phone_number)
        )

        # Revoke all previously active codes for this phone number.
        self.db.execute(
            update(VerificationCode)
            .where(
                VerificationCode.phone_number == phone_number,
                VerificationCode.type == OTP_TYPE,
                VerificationCode.used_at.is_(None),
                VerificationCode.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )

        code = generate_otp_code()

        verification_code = VerificationCode(
            user_id=user.id if user is not None else None,
            phone_number=phone_number,
            type=OTP_TYPE,
            code_hash=hash_otp_code(
                phone_number=phone_number,
                code=code,
                otp_type=OTP_TYPE,
            ),
            expires_at=now + timedelta(
                seconds=settings.OTP_TTL_SECONDS
            ),
            attempts_count=0,
            created_at=now,
        )

        try:
            self.db.add(verification_code)
            self.db.commit()
        except SQLAlchemyError:
            self.db.rollback()
            raise

        # Persist first so a delivery failure still counts toward
        # the request limit and can be audited.
        try:
            self.sms_provider.send(
                to=phone_number,
                message=(
                    f"Your verification code is {code}. "
                    f"It expires in "
                    f"{settings.OTP_TTL_SECONDS // 60} minutes."
                ),
            )
        except Exception:
            logger.error(
                "OTP delivery failed using provider %s",
                type(self.sms_provider).__name__,
            )

            try:
                verification_code.revoked_at = self._now()
                self.db.commit()
            except SQLAlchemyError:
                self.db.rollback()
                logger.exception("Could not revoke undelivered OTP")

            raise OtpDeliveryFailedError from None
