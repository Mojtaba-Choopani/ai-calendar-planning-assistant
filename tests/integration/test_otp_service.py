
import re
import secrets
from datetime import timedelta
from time import monotonic
import pytest

from concurrent.futures import ThreadPoolExecutor
from threading import Event, Barrier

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
    *,
    pause_after_lock: int = 2,
) -> type[Session]:
    """
    Create a test session that pauses after acquiring
    a selected PostgreSQL advisory transaction lock.
    """

    class LockHoldingSession(Session):

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.lock_acquisition_count = 0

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
                self.lock_acquisition_count += 1

                if (
                    self.lock_acquisition_count
                    == pause_after_lock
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

def seed_ip_request_history_for_test(
    db_session: Session,
    *,
    request_ip: str,
    count: int,
) -> str:
    """Seed OTP request history for IP rate-limit tests."""

    request_ip_hash = fingerprint_ip(request_ip)
    now = OtpService._now()

    records = [
        VerificationCode(
            user_id=None,
            phone_number=generate_test_phone(),
            request_ip_hash=request_ip_hash,
            type=OTP_TYPE,
            code_hash=f"test-seed-hash-{index}",
            expires_at=now + timedelta(minutes=5),
            attempts_count=0,
            created_at=now - timedelta(seconds=30),
        )
        for index in range(count)
    ]

    db_session.add_all(records)
    db_session.commit()

    return request_ip_hash

def test_ip_request_limit_is_enforced(
    db_session,
    fake_sms_provider,
):
    """Allow the 20th request and reject the 21st."""

    request_ip = "192.0.2.30"

    ip_hash = seed_ip_request_history_for_test(
        db_session,
        request_ip=request_ip,
        count=settings.OTP_IP_MAX_REQUESTS_PER_WINDOW - 1,
    )

    first_phone = generate_test_phone()
    second_phone = generate_test_phone()

    service = OtpService(
        db=db_session,
        sms_provider=fake_sms_provider,
    )

    # The 20th request must succeed.
    service.request_code(
        first_phone,
        client_ip=request_ip,
    )

    assert len(fake_sms_provider.sent_messages) == 1

    # The 21st request must be rejected.
    with pytest.raises(OtpRequestThrottledError):
        service.request_code(
            second_phone,
            client_ip=request_ip,
        )

    assert len(fake_sms_provider.sent_messages) == 1

    request_count = db_session.scalar(
        select(func.count(VerificationCode.id)).where(
            VerificationCode.request_ip_hash == ip_hash,
            VerificationCode.type == OTP_TYPE,
        )
    )

    assert request_count == settings.OTP_IP_MAX_REQUESTS_PER_WINDOW

def test_different_ips_have_independent_rate_limits(
    db_session,
    fake_sms_provider,
):
    """An IP limit must not affect another IP."""

    blocked_ip = "192.0.2.31"
    allowed_ip = "192.0.2.32"

    seed_ip_request_history_for_test(
        db_session,
        request_ip=blocked_ip,
        count=settings.OTP_IP_MAX_REQUESTS_PER_WINDOW,
    )

    phone_number = generate_test_phone()

    service = OtpService(
        db=db_session,
        sms_provider=fake_sms_provider,
    )

    # A different IP must still be allowed.
    service.request_code(
        phone_number,
        client_ip=allowed_ip,
    )

    assert len(fake_sms_provider.sent_messages) == 1

    record = db_session.scalar(
        select(VerificationCode).where(
            VerificationCode.phone_number == phone_number,
            VerificationCode.type == OTP_TYPE,
        )
    )

    assert record is not None

    assert record.request_ip_hash == fingerprint_ip(
        allowed_ip
    )


def test_concurrent_requests_from_same_ip_respect_ip_limit(
    test_engine,
    fake_sms_provider,
):
    """Concurrent requests must not exceed the IP request limit."""

    request_ip = (
        f"203.0.113.{secrets.randbelow(254) + 1}"
    )

    ip_hash = None

    try:
        # Seed 19 requests using an independent committed session.
        with Session(bind=test_engine) as seed_db:
            ip_hash = seed_ip_request_history_for_test(
                seed_db,
                request_ip=request_ip,
                count=(
                    settings.OTP_IP_MAX_REQUESTS_PER_WINDOW - 1
                ),
            )

        first_phone = generate_test_phone()
        second_phone = generate_test_phone()

        assert first_phone != second_phone

        start_barrier = Barrier(3)

        def run_request(phone_number: str) -> str:
            start_barrier.wait(timeout=5)

            return execute_otp_request(
                test_engine,
                fake_sms_provider,
                phone_number,
                request_ip,
            )

        with ThreadPoolExecutor(max_workers=2) as executor:

            first_future = executor.submit(
                run_request,
                first_phone,
            )

            second_future = executor.submit(
                run_request,
                second_phone,
            )

            # Release both workers simultaneously.
            start_barrier.wait(timeout=5)

            results = [
                first_future.result(timeout=10),
                second_future.result(timeout=10),
            ]

        assert sorted(results) == [
            "sent",
            "throttled",
        ]

        assert len(fake_sms_provider.sent_messages) == 1

    finally:
        # Clean up only records belonging to this test IP.
        if ip_hash is not None:
            with Session(bind=test_engine) as cleanup_db:
                cleanup_db.execute(
                    delete(VerificationCode).where(
                        VerificationCode.request_ip_hash == ip_hash
                    )
                )
                cleanup_db.commit()


def test_ipv6_addresses_in_same_subnet_share_rate_limit(
    db_session,
    fake_sms_provider,
):
    """IPv6 addresses in the same /64 must share IP limits."""

    first_ip = "2001:db8:abcd:1234::1"
    second_ip = "2001:db8:abcd:1234:ffff::2"

    # Both addresses must produce the same fingerprint.
    first_hash = fingerprint_ip(first_ip)
    second_hash = fingerprint_ip(second_ip)

    assert first_hash == second_hash

    # Seed the maximum allowed request history.
    seed_ip_request_history_for_test(
        db_session,
        request_ip=first_ip,
        count=settings.OTP_IP_MAX_REQUESTS_PER_WINDOW,
    )

    service = OtpService(
        db=db_session,
        sms_provider=fake_sms_provider,
    )

    # A different IPv6 address in the same /64
    # must still be throttled.
    with pytest.raises(OtpRequestThrottledError):
        service.request_code(
            generate_test_phone(),
            client_ip=second_ip,
        )

    assert len(fake_sms_provider.sent_messages) == 0


def test_ip_advisory_lock_timeout_is_enforced(
    test_engine,
    fake_sms_provider,
):
    """Reject a request when the IP lock cannot be acquired in time."""

    request_ip = (
        f"203.0.113.{secrets.randbelow(254) + 1}"
    )

    request_ip_hash = fingerprint_ip(request_ip)

    first_phone = generate_test_phone()
    second_phone = generate_test_phone()

    lock_acquired = Event()
    release_lock = Event()

    lock_session = create_lock_holding_session(
        lock_acquired,
        release_lock,
        pause_after_lock=1,
    )

    timeout_seconds = (
        settings.OTP_IP_LOCK_TIMEOUT_MS / 1000
    )

    try:
        with ThreadPoolExecutor(max_workers=1) as executor:

            first_future = executor.submit(
                execute_otp_request,
                test_engine,
                fake_sms_provider,
                first_phone,
                request_ip,
                lock_session,
            )

            try:
                # Wait until the first request acquires IP lock.
                assert lock_acquired.wait(timeout=5), (
                    "First request did not acquire IP advisory lock."
                )

                # Second request must time out.
                started_at = monotonic()

                second_result = execute_otp_request(
                    test_engine,
                    fake_sms_provider,
                    second_phone,
                    request_ip,
                )

                elapsed = monotonic() - started_at

                assert second_result == "throttled"

                assert elapsed >= timeout_seconds * 0.9

                assert elapsed < timeout_seconds + 3

            finally:
                # Always release the first transaction's lock.
                release_lock.set()

            assert first_future.result(timeout=10) == "sent"

        # Only the first request should send SMS.
        assert len(fake_sms_provider.sent_messages) == 1

    finally:
        release_lock.set()

        # Clean up records created by this test.
        with Session(bind=test_engine) as cleanup_db:
            cleanup_db.execute(
                delete(VerificationCode).where(
                    VerificationCode.request_ip_hash
                    == request_ip_hash
                )
            )
            cleanup_db.commit()


def test_ip_lock_is_released_after_phone_throttle(
    test_engine,
    fake_sms_provider,
):
    """A throttled phone request must release its IP lock."""

    request_ip = "192.0.2.41"
    phone_number = generate_test_phone()

    ip_hash = fingerprint_ip(request_ip)
    now = OtpService._now()

    # Create a recent request for the target phone.
    with Session(bind=test_engine) as seed_db:
        seed_db.add(
            VerificationCode(
                user_id=None,
                phone_number=phone_number,
                request_ip_hash=ip_hash,
                type=OTP_TYPE,
                code_hash="test-cooldown-hash",
                expires_at=now + timedelta(minutes=5),
                attempts_count=0,
                created_at=now,
            )
        )
        seed_db.commit()

    try:
        # Keep the first session open after throttling.
        with Session(bind=test_engine) as first_db:

            first_service = OtpService(
                db=first_db,
                sms_provider=fake_sms_provider,
            )

            with pytest.raises(OtpRequestThrottledError):
                first_service.request_code(
                    phone_number,
                    client_ip=request_ip,
                )

            # A separate database transaction must be able
            # to acquire the same IP lock immediately.
            with Session(bind=test_engine) as second_db:

                second_service = OtpService(
                    db=second_db,
                    sms_provider=fake_sms_provider,
                )

                second_service.request_code(
                    generate_test_phone(),
                    client_ip=request_ip,
                )

        assert len(fake_sms_provider.sent_messages) == 1

    finally:
        with Session(bind=test_engine) as cleanup_db:
            cleanup_db.execute(
                delete(VerificationCode).where(
                    VerificationCode.request_ip_hash == ip_hash
                )
            )
            cleanup_db.commit()


def test_failed_sms_delivery_counts_toward_ip_limit(
    db_session,
    fake_sms_provider,
):
    """Failed SMS delivery must still consume an IP request."""

    request_ip = "192.0.2.42"

    seed_ip_request_history_for_test(
        db_session,
        request_ip=request_ip,
        count=settings.OTP_IP_MAX_REQUESTS_PER_WINDOW - 1,
    )

    fake_sms_provider.error = RuntimeError(
        "Simulated SMS delivery failure."
    )

    first_phone = generate_test_phone()
    second_phone = generate_test_phone()

    service = OtpService(
        db=db_session,
        sms_provider=fake_sms_provider,
    )

    # The 20th request is accepted, but SMS delivery fails.
    with pytest.raises(OtpDeliveryFailedError):
        service.request_code(
            first_phone,
            client_ip=request_ip,
        )

    record = db_session.scalar(
        select(VerificationCode).where(
            VerificationCode.phone_number == first_phone,
            VerificationCode.type == OTP_TYPE,
        )
    )

    assert record is not None
    assert record.revoked_at is not None

    assert record.request_ip_hash == fingerprint_ip(
        request_ip
    )

    # The failed delivery must still consume the 20th request.
    with pytest.raises(OtpRequestThrottledError):
        service.request_code(
            second_phone,
            client_ip=request_ip,
        )

    assert len(fake_sms_provider.sent_messages) == 1