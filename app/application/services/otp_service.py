
import logging
import re
import time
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

from app.core.ip_fingerprint import (
    InvalidIPAddressError,
    fingerprint_ip,
)

logger = logging.getLogger(__name__)

OTP_TYPE = "phone_auth"


class InvalidPhoneNumberError(ValueError):
    """Raised when a phone number is not in supported E.164 format."""


class OtpRequestThrottledError(Exception):
    """Raised when an OTP request exceeds configured rate limits."""


class OtpDeliveryFailedError(Exception):
    """Raised when the SMS provider fails to deliver an OTP."""


class InvalidClientIPAddressError(ValueError):
    """Raised when the client IP address is unavailable or invalid."""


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

    def _acquire_ip_advisory_lock(
        self,
        request_ip_hash: str,
    ) -> None:
        """
        Acquire a transaction-level advisory lock for an IP.

        Wait up to the configured timeout.
        The lock remains active until transaction commit or rollback.
        """

        lock_key = f"{OTP_TYPE}:ip:{request_ip_hash}"

        timeout_seconds = (
            settings.OTP_IP_LOCK_TIMEOUT_MS / 1000
        )

        deadline = time.monotonic() + timeout_seconds

        while True:
            lock_acquired = self.db.scalar(
                select(
                    func.pg_try_advisory_xact_lock(
                        func.hashtextextended(lock_key, 0)
                    )
                )
            )

            if lock_acquired:
                return

            remaining = deadline - time.monotonic()

            if remaining <= 0:
                raise OtpRequestThrottledError

            time.sleep(min(0.05, remaining))

    def request_code(
        self,
        phone_number: str,
        *,
        client_ip: str,
    ) -> None:
        """
        Create and send an OTP without revealing account existence.

        PostgreSQL transaction-level advisory locks serialize
        OTP requests for the same phone number.
        """

        phone_number = normalize_phone_number(phone_number)

        try:
            request_ip_hash = fingerprint_ip(client_ip)

        except InvalidIPAddressError:
            raise InvalidClientIPAddressError(
                "A valid client IP address is required."
            ) from None

        lock_key = f"{OTP_TYPE}:{phone_number}"

        try:
            # --------------------------------------------------
            # 1. Acquire IP advisory lock.
            # --------------------------------------------------

            self._acquire_ip_advisory_lock(request_ip_hash)

            # --------------------------------------------------
            # 2. Check IP request limit.
            # --------------------------------------------------
            now = self._now()

            ip_window_start = now - timedelta(
                seconds=settings.OTP_IP_REQUEST_WINDOW_SECONDS
            )

            ip_request_count = self.db.scalar(
                select(func.count(VerificationCode.id)).where(
                    VerificationCode.request_ip_hash == request_ip_hash,
                    VerificationCode.type == OTP_TYPE,
                    VerificationCode.created_at >= ip_window_start,
                )
            ) or 0

            if ip_request_count >= settings.OTP_IP_MAX_REQUESTS_PER_WINDOW:
                raise OtpRequestThrottledError

            # --------------------------------------------------
            # 3. Acquire phone advisory lock.
            # --------------------------------------------------

            phone_lock_key = f"{OTP_TYPE}:phone:{phone_number}"

            phone_lock_acquired = self.db.scalar(
                select(
                    func.pg_try_advisory_xact_lock(
                        func.hashtextextended(phone_lock_key, 0)
                    )
                )
            )

            if not phone_lock_acquired:
                raise OtpRequestThrottledError

            # --------------------------------------------------
            # 4. Check phone request limits.
            # --------------------------------------------------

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

                if (
                    cooldown_elapsed
                    < settings.OTP_RESEND_COOLDOWN_SECONDS
                ):
                    raise OtpRequestThrottledError

            if request_count >= settings.OTP_MAX_REQUESTS_PER_WINDOW:
                raise OtpRequestThrottledError

            # --------------------------------------------------
            # 3. Find the associated user.
            # --------------------------------------------------

            user = self.db.scalar(
                select(User).where(
                    User.phone_number == phone_number
                )
            )

            # --------------------------------------------------
            # 4. Revoke previous active OTP codes.
            # --------------------------------------------------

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

            # --------------------------------------------------
            # 5. Generate and persist a new OTP.
            # --------------------------------------------------

            code = generate_otp_code()

            verification_code = VerificationCode(
                user_id=user.id if user is not None else None,
                phone_number=phone_number,
                request_ip_hash=request_ip_hash,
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
            self.db.add(verification_code)

            self.db.commit()

        except OtpRequestThrottledError:
            # Release the transaction-level advisory lock.
            self.db.rollback()
            raise

        except Exception:
            # Roll back on database or unexpected failures.
            self.db.rollback()
            raise

        # ------------------------------------------------------
        # 6. Send SMS outside the database transaction.
        # ------------------------------------------------------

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

                logger.exception(
                    "Could not revoke undelivered OTP"
                )

            raise OtpDeliveryFailedError from None