
import re
import secrets
from datetime import timedelta

import pytest

from concurrent.futures import ThreadPoolExecutor
from threading import Event

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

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

from app.core.ip_fingerprint import fingerprint_ip

TEST_CLIENT_IP = "192.0.2.10"
pytestmark = pytest.mark.integration


def generate_test_phone() -> str:
    """Generate a unique valid phone number."""

    suffix = secrets.randbelow(10_000_000)

    return f"+98912{suffix:07d}"


def create_lock_holding_session(
    lock_acquired: Event,
    release_lock: Event,
) -> type[Session]:
    """
    Create a test Session that pauses after acquiring
    the PostgreSQL advisory transaction lock.
    """

    class LockHoldingSession(Session):

        def scalar(self, statement, *args, **kwargs):
            result = super().scalar(
                statement,
                *args,
                **kwargs,
            )

            if (
                "pg_try_advisory_xact_lock"
                in str(statement).lower()
                and result
            ):
                lock_acquired.set()

                if not release_lock.wait(timeout=10):
                    raise TimeoutError(
                        "Timed out waiting to release advisory lock."
                    )

            return result

    return LockHoldingSession


def execute_otp_request(
    test_engine,
    sms_provider,
    phone_number: str,
    client_ip: str,
    session_class: type[Session] = Session,
) -> str:
    """Execute an OTP request using an independent DB session."""

    try:
        with session_class(bind=test_engine) as db:
            service = OtpService(
                db=db,
                sms_provider=sms_provider,
            )

            service.request_code(
                phone_number,
                client_ip=client_ip,
            )

        return "sent"

    except OtpRequestThrottledError:
        return "throttled"


def cleanup_otp_records(
    test_engine,
    phone_numbers: list[str],
) -> None:
    """Remove committed OTP records created by concurrency tests."""

    with Session(test_engine) as db:
        db.execute(
            delete(VerificationCode).where(
                VerificationCode.phone_number.in_(phone_numbers),
                VerificationCode.type == OTP_TYPE,
            )
        )

        db.commit()

def test_request_code_persists_otp_in_database(
    db_session,
    fake_sms_provider,
):
    phone_number = generate_test_phone()

    service = OtpService(
        db=db_session,
        sms_provider=fake_sms_provider,
    )

    service.request_code(
        phone_number,
        client_ip=TEST_CLIENT_IP,
    )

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
    assert record.request_ip_hash is not None

    assert record.request_ip_hash == fingerprint_ip(
        TEST_CLIENT_IP
    )


def test_otp_resend_is_throttled(
    db_session,
    fake_sms_provider,
):
    phone_number = generate_test_phone()

    service = OtpService(
        db=db_session,
        sms_provider=fake_sms_provider,
    )

    service.request_code(
        phone_number,
        client_ip=TEST_CLIENT_IP,
    )

    with pytest.raises(OtpRequestThrottledError):
        service.request_code(
            phone_number,
            client_ip=TEST_CLIENT_IP,
        )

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
        service.request_code(
            phone_number,
            client_ip=TEST_CLIENT_IP,
        )

    record = db_session.scalar(
        select(VerificationCode).where(
            VerificationCode.phone_number == phone_number,
            VerificationCode.type == OTP_TYPE,
        )
    )

    assert record is not None
    assert record.revoked_at is not None



def test_concurrent_otp_requests_for_same_phone_are_serialized(
    test_engine,
    fake_sms_provider,
):
    """
    Only one concurrent OTP request for the same phone
    number should succeed.
    """

    phone_number = generate_test_phone()

    lock_acquired = Event()
    release_lock = Event()

    lock_session = create_lock_holding_session(
        lock_acquired,
        release_lock,
    )

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:

            # Request A acquires the lock and pauses.
            first_future = executor.submit(
                execute_otp_request,
                test_engine,
                fake_sms_provider,
                phone_number,
                TEST_CLIENT_IP,
                lock_session,
            )

            try:
                assert lock_acquired.wait(timeout=5), (
                    "First request did not acquire advisory lock."
                )

                # Request B attempts the same phone while
                # Request A still holds the lock.
                second_future = executor.submit(
                    execute_otp_request,
                    test_engine,
                    fake_sms_provider,
                    phone_number,
                    TEST_CLIENT_IP,
                )

                second_result = second_future.result(timeout=5)

                assert second_result == "throttled"

            finally:
                # Release Request A even if an assertion fails.
                release_lock.set()

            first_result = first_future.result(timeout=5)

        assert first_result == "sent"

        # Exactly one SMS must have been sent.
        assert len(fake_sms_provider.sent_messages) == 1

        assert (
            fake_sms_provider.sent_messages[0]["to"]
            == phone_number
        )

        # Exactly one OTP record must exist.
        with Session(test_engine) as db:
            record_count = db.scalar(
                select(func.count(VerificationCode.id)).where(
                    VerificationCode.phone_number == phone_number,
                    VerificationCode.type == OTP_TYPE,
                )
            )

        assert record_count == 1

    finally:
        release_lock.set()

        cleanup_otp_records(
            test_engine,
            [phone_number],
        )


def test_concurrent_otp_requests_for_different_phones_are_independent(
    test_engine,
    fake_sms_provider,
):
    """
    Concurrent requests for different phone numbers
    must not block each other.
    """
    first_ip = "192.0.2.10"
    second_ip = "192.0.2.11"
    first_phone = generate_test_phone()
    second_phone = generate_test_phone()

    assert first_phone != second_phone

    lock_acquired = Event()
    release_lock = Event()

    lock_session = create_lock_holding_session(
        lock_acquired,
        release_lock,
    )

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:

            # Request A acquires its phone-specific lock.
            first_future = executor.submit(
                execute_otp_request,
                test_engine,
                fake_sms_provider,
                first_phone,
                first_ip,
                lock_session,
            )

            try:
                assert lock_acquired.wait(timeout=5), (
                    "First request did not acquire advisory lock."
                )

                # Request B uses a different phone number.
                # It must complete while Request A is paused.
                second_future = executor.submit(
                    execute_otp_request,
                    test_engine,
                    fake_sms_provider,
                    second_phone,
                    second_ip,
                )

                second_result = second_future.result(timeout=5)

                assert second_result == "sent"

                # The first request is still holding its lock.
                assert len(fake_sms_provider.sent_messages) == 1

            finally:
                release_lock.set()

            first_result = first_future.result(timeout=5)

        assert first_result == "sent"

        assert len(fake_sms_provider.sent_messages) == 2

        recipients = {
            message["to"]
            for message in fake_sms_provider.sent_messages
        }

        assert recipients == {
            first_phone,
            second_phone,
        }

        # Verify both OTP records were persisted.
        with Session(test_engine) as db:
            record_count = db.scalar(
                select(func.count(VerificationCode.id)).where(
                    VerificationCode.phone_number.in_(
                        [first_phone, second_phone]
                    ),
                    VerificationCode.type == OTP_TYPE,
                )
            )

        assert record_count == 2

    finally:
        release_lock.set()

        cleanup_otp_records(
            test_engine,
            [first_phone, second_phone],
        )


def test_other_verification_types_do_not_throttle_otp(
    db_session,
    fake_sms_provider,
):
    """Other verification types must not affect phone OTP limits."""

    phone_number = generate_test_phone()

    now = OtpService._now()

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

    service.request_code(
        phone_number,
        client_ip=TEST_CLIENT_IP,
    )

    assert len(fake_sms_provider.sent_messages) == 1

    for record in unrelated_records:
        assert record.revoked_at is None