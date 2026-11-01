
import re
import secrets
from datetime import timedelta

import pytest

from sqlalchemy import select

from app.application.services.otp_service import (
    OTP_TYPE,
    OtpService,
    OtpRequestThrottledError,
    OtpDeliveryFailedError,
)

from app.core.security import hash_otp_code
from app.core.config import settings

from app.infrastructure.database.models.user import (
    VerificationCode,
)


pytestmark = pytest.mark.integration


def generate_test_phone() -> str:
    """Generate a unique valid phone number."""

    suffix = secrets.randbelow(10_000_000)

    return f"+98912{suffix:07d}"


def test_request_code_persists_otp_in_database(
    db_session,
    fake_sms_provider,
):
    phone_number = generate_test_phone()

    service = OtpService(
        db=db_session,
        sms_provider=fake_sms_provider,
    )

    service.request_code(phone_number)

    record = db_session.scalar(
        select(VerificationCode).where(
            VerificationCode.phone_number == phone_number,
            VerificationCode.type == OTP_TYPE,
        )
    )

    assert record is not None
    assert record.user_id is None
    assert record.attempts_count == 0
    assert record.revoked_at is None
    assert record.expires_at > record.created_at

    assert len(fake_sms_provider.sent_messages) == 1

    sent_message = fake_sms_provider.sent_messages[0]

    assert sent_message["to"] == phone_number

    match = re.search(
        r"\b(\d{6})\b",
        sent_message["message"],
    )

    assert match is not None

    code = match.group(1)

    expected_hash = hash_otp_code(
        phone_number=phone_number,
        code=code,
        otp_type=OTP_TYPE,
    )

    assert record.code_hash == expected_hash
    assert record.code_hash != code


def test_otp_resend_is_throttled(
    db_session,
    fake_sms_provider,
):
    phone_number = generate_test_phone()

    service = OtpService(
        db=db_session,
        sms_provider=fake_sms_provider,
    )

    service.request_code(phone_number)

    with pytest.raises(OtpRequestThrottledError):
        service.request_code(phone_number)

    assert len(fake_sms_provider.sent_messages) == 1


def test_failed_sms_delivery_revokes_otp(
    db_session,
    fake_sms_provider,
):
    phone_number = generate_test_phone()

    fake_sms_provider.error = RuntimeError(
        "Simulated SMS delivery failure."
    )

    service = OtpService(
        db=db_session,
        sms_provider=fake_sms_provider,
    )

    with pytest.raises(OtpDeliveryFailedError):
        service.request_code(phone_number)

    record = db_session.scalar(
        select(VerificationCode).where(
            VerificationCode.phone_number == phone_number,
            VerificationCode.type == OTP_TYPE,
        )
    )

    assert record is not None
    assert record.revoked_at is not None


def test_other_verification_types_do_not_throttle_otp(
    db_session,
    fake_sms_provider,
):
    phone_number = generate_test_phone()

    now = OtpService._now()

    # Insert unrelated verification records.
    unrelated_records = [
        VerificationCode(
            phone_number=phone_number,
            user_id=None,
            type="email_verification",
            code_hash=f"test-hash-{index}",
            expires_at=now + timedelta(minutes=5),
            attempts_count=0,
            created_at=now,
        )
        for index in range(
            settings.OTP_MAX_REQUESTS_PER_WINDOW
        )
    ]

    db_session.add_all(unrelated_records)
    db_session.flush()

    service = OtpService(
        db=db_session,
        sms_provider=fake_sms_provider,
    )

    # Email verification records must not affect phone OTP limits.
    service.request_code(phone_number)

    assert len(fake_sms_provider.sent_messages) == 1

    for record in unrelated_records:
        assert record.revoked_at is None
