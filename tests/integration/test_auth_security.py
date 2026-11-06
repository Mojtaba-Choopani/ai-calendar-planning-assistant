
import re
import secrets
from datetime import datetime, timedelta, timezone

import pytest

from sqlalchemy import func, select

from app.core.tokens import hash_refresh_token

from app.infrastructure.database.models.user import (
    User,
    UserSession,
    VerificationCode,
)

from app.core.config import settings


pytestmark = pytest.mark.integration


def generate_test_phone() -> str:
    """Generate a unique valid phone number."""

    suffix = secrets.randbelow(10_000_000)

    return f"+98912{suffix:07d}"


def test_existing_user_login(
    api_client,
    db_session,
    fake_sms_provider,
):
    """
    Verify that an existing user can log in using OTP
    without creating a duplicate user account.
    """

    phone_number = generate_test_phone()

    now = datetime.now(timezone.utc).replace(tzinfo=None)

    # --------------------------------------------------
    # Step 1: Create an existing user
    # --------------------------------------------------

    existing_user = User(
        phone_number=phone_number,
        is_active=True,
        is_phone_verified=True,
        is_email_verified=False,
        created_at=now,
        updated_at=now,
    )

    db_session.add(existing_user)
    db_session.flush()

    existing_user_id = existing_user.id

    # --------------------------------------------------
    # Step 2: Request OTP
    # --------------------------------------------------

    request_response = api_client.post(
        "/api/v1/auth/otp/request",
        json={
            "phone_number": phone_number,
        },
    )

    assert request_response.status_code == 202

    assert len(fake_sms_provider.sent_messages) == 1

    sms_message = fake_sms_provider.sent_messages[0]

    assert sms_message["to"] == phone_number

    # --------------------------------------------------
    # Step 3: Extract OTP from fake SMS
    # --------------------------------------------------

    match = re.search(
        r"\b(\d{6})\b",
        sms_message["message"],
    )

    assert match is not None

    otp_code = match.group(1)

    # --------------------------------------------------
    # Step 4: Verify OTP through API
    # --------------------------------------------------

    verify_response = api_client.post(
        "/api/v1/auth/otp/verify",
        json={
            "phone_number": phone_number,
            "code": otp_code,
        },
    )

    assert verify_response.status_code == 200

    response_data = verify_response.json()

    assert response_data["access_token"]
    assert response_data["refresh_token"]
    assert response_data["token_type"] == "bearer"

    assert response_data["is_new_user"] is False

    # --------------------------------------------------
    # Step 5: Verify no duplicate user was created
    # --------------------------------------------------

    users = db_session.scalars(
        select(User).where(
            User.phone_number == phone_number
        )
    ).all()

    assert len(users) == 1

    assert users[0].id == existing_user_id

    # --------------------------------------------------
    # Step 6: Verify existing user remains active
    # --------------------------------------------------

    user = users[0]

    assert user.is_active is True
    assert user.is_phone_verified is True

    # --------------------------------------------------
    # Step 7: Verify OTP consumption
    # --------------------------------------------------

    verification = db_session.scalar(
        select(VerificationCode).where(
            VerificationCode.phone_number == phone_number,
        )
    )

    assert verification is not None
    assert verification.user_id == existing_user_id
    assert verification.used_at is not None

    # --------------------------------------------------
    # Step 8: Verify new session creation
    # --------------------------------------------------

    user_sessions = db_session.scalars(
        select(UserSession).where(
            UserSession.user_id == existing_user_id
        )
    ).all()

    assert len(user_sessions) == 1

    user_session = user_sessions[0]

    assert user_session.revoked_at is None

    assert (
        user_session.refresh_token_hash
        == hash_refresh_token(
            response_data["refresh_token"]
        )
    )

    # --------------------------------------------------
    # Step 9: Verify total user count for this phone
    # --------------------------------------------------

    user_count = db_session.scalar(
        select(func.count(User.id)).where(
            User.phone_number == phone_number
        )
    )

    assert user_count == 1


def test_invalid_otp_is_rejected_and_attempt_is_recorded(
    api_client,
    db_session,
    fake_sms_provider,
):
    """Reject an incorrect OTP and persist the failed attempt."""

    phone_number = generate_test_phone()

    # Step 1: Request OTP.
    request_response = api_client.post(
        "/api/v1/auth/otp/request",
        json={"phone_number": phone_number},
    )

    assert request_response.status_code == 202
    assert len(fake_sms_provider.sent_messages) == 1

    # Step 2: Extract the actual OTP.
    sms_message = fake_sms_provider.sent_messages[0]

    match = re.search(
        r"\b(\d{6})\b",
        sms_message["message"],
    )

    assert match is not None

    correct_code = match.group(1)

    # Generate a guaranteed incorrect six-digit code.
    wrong_code = f"{(int(correct_code) + 1) % 1_000_000:06d}"

    # Step 3: Submit the incorrect OTP.
    verify_response = api_client.post(
        "/api/v1/auth/otp/verify",
        json={
            "phone_number": phone_number,
            "code": wrong_code,
        },
    )

    assert verify_response.status_code == 400

    assert verify_response.json()["detail"] == (
        "Invalid or expired verification code."
    )

    # Step 4: Verify failed attempt was persisted.
    verification = db_session.scalar(
        select(VerificationCode).where(
            VerificationCode.phone_number == phone_number,
        )
    )

    assert verification is not None
    assert verification.attempts_count == 1
    assert verification.used_at is None
    assert verification.revoked_at is None

    # Step 5: Verify no user was created.
    user_count = db_session.scalar(
        select(func.count(User.id)).where(
            User.phone_number == phone_number,
        )
    )

    assert user_count == 0

    # Step 6: Verify no session was created.
    session_count = db_session.scalar(
        select(func.count(UserSession.id)).join(
            User,
            UserSession.user_id == User.id,
        ).where(
            User.phone_number == phone_number,
        )
    )

    assert session_count == 0


def test_expired_otp_is_rejected_and_revoked(
    api_client,
    db_session,
    fake_sms_provider,
):
    """Reject an expired OTP and persist its revocation."""

    phone_number = generate_test_phone()

    # Step 1: Request OTP.
    request_response = api_client.post(
        "/api/v1/auth/otp/request",
        json={"phone_number": phone_number},
    )

    assert request_response.status_code == 202
    assert len(fake_sms_provider.sent_messages) == 1

    # Step 2: Retrieve the OTP.
    sms_message = fake_sms_provider.sent_messages[0]

    match = re.search(
        r"\b(\d{6})\b",
        sms_message["message"],
    )

    assert match is not None

    correct_code = match.group(1)

    # Step 3: Retrieve the verification record.
    verification = db_session.scalar(
        select(VerificationCode).where(
            VerificationCode.phone_number == phone_number,
        )
    )

    assert verification is not None

    # Step 4: Force OTP expiration.
    verification.expires_at = (
        datetime.now(timezone.utc).replace(tzinfo=None)
        - timedelta(seconds=1)
    )

    db_session.flush()

    # Step 5: Submit the correct but expired OTP.
    verify_response = api_client.post(
        "/api/v1/auth/otp/verify",
        json={
            "phone_number": phone_number,
            "code": correct_code,
        },
    )

    assert verify_response.status_code == 400

    assert verify_response.json()["detail"] == (
        "Invalid or expired verification code."
    )

    # Step 6: Verify OTP revocation in PostgreSQL.
    db_session.refresh(verification)

    assert verification.revoked_at is not None
    assert verification.used_at is None
    assert verification.attempts_count == 0

    # Step 7: Verify no user was created.
    user_count = db_session.scalar(
        select(func.count(User.id)).where(
            User.phone_number == phone_number,
        )
    )

    assert user_count == 0

    # Step 8: Verify no session was created.
    session_count = db_session.scalar(
        select(func.count(UserSession.id)).join(
            User,
            UserSession.user_id == User.id,
        ).where(
            User.phone_number == phone_number,
        )
    )

    assert session_count == 0


def test_reused_otp_is_rejected_without_creating_another_session(
    api_client,
    db_session,
    fake_sms_provider,
):
    """Prevent an already consumed OTP from being reused."""

    phone_number = generate_test_phone()

    # Step 1: Request OTP.
    request_response = api_client.post(
        "/api/v1/auth/otp/request",
        json={"phone_number": phone_number},
    )

    assert request_response.status_code == 202
    assert len(fake_sms_provider.sent_messages) == 1

    # Step 2: Extract OTP from fake SMS.
    sms_message = fake_sms_provider.sent_messages[0]

    match = re.search(
        r"\b(\d{6})\b",
        sms_message["message"],
    )

    assert match is not None

    otp_code = match.group(1)

    # Step 3: Authenticate successfully with OTP.
    first_verify_response = api_client.post(
        "/api/v1/auth/otp/verify",
        json={
            "phone_number": phone_number,
            "code": otp_code,
        },
    )

    assert first_verify_response.status_code == 200

    first_result = first_verify_response.json()

    assert first_result["is_new_user"] is True
    assert first_result["access_token"]
    assert first_result["refresh_token"]

    # Step 4: Verify OTP was consumed.
    verification = db_session.scalar(
        select(VerificationCode).where(
            VerificationCode.phone_number == phone_number,
        )
    )

    assert verification is not None
    assert verification.used_at is not None
    assert verification.revoked_at is None

    # Step 5: Attempt to reuse the same OTP.
    second_verify_response = api_client.post(
        "/api/v1/auth/otp/verify",
        json={
            "phone_number": phone_number,
            "code": otp_code,
        },
    )

    assert second_verify_response.status_code == 400

    assert second_verify_response.json()["detail"] == (
        "Invalid or expired verification code."
    )

    # Step 6: Verify only one user exists.
    user_count = db_session.scalar(
        select(func.count(User.id)).where(
            User.phone_number == phone_number,
        )
    )

    assert user_count == 1

    # Step 7: Verify no additional session was created.
    session_count = db_session.scalar(
        select(func.count(UserSession.id)).where(
            UserSession.user_id == verification.user_id,
        )
    )

    assert session_count == 1

    # Step 8: Verify OTP remains consumed.
    db_session.refresh(verification)

    assert verification.used_at is not None
    assert verification.revoked_at is None

    # No additional SMS should have been sent.
    assert len(fake_sms_provider.sent_messages) == 1


def test_otp_is_revoked_after_maximum_failed_attempts(
    api_client,
    db_session,
    fake_sms_provider,
):
    """
    Revoke OTP after the maximum number of failed attempts
    and reject subsequent verification requests.
    """

    phone_number = generate_test_phone()

    # Step 1: Request OTP.
    request_response = api_client.post(
        "/api/v1/auth/otp/request",
        json={"phone_number": phone_number},
    )

    assert request_response.status_code == 202
    assert len(fake_sms_provider.sent_messages) == 1

    # Step 2: Extract the correct OTP.
    sms_message = fake_sms_provider.sent_messages[0]

    match = re.search(
        r"\b(\d{6})\b",
        sms_message["message"],
    )

    assert match is not None

    correct_code = match.group(1)

    # Generate a guaranteed incorrect OTP.
    wrong_code = f"{(int(correct_code) + 1) % 1_000_000:06d}"

    # Step 3: Submit incorrect OTP repeatedly.
    for attempt in range(1, settings.OTP_MAX_ATTEMPTS + 1):

        response = api_client.post(
            "/api/v1/auth/otp/verify",
            json={
                "phone_number": phone_number,
                "code": wrong_code,
            },
        )

        assert response.status_code == 400

        assert response.json()["detail"] == (
            "Invalid or expired verification code."
        )

        # Verify the persisted attempt count.
        verification = db_session.scalar(
            select(VerificationCode).where(
                VerificationCode.phone_number == phone_number,
            )
        )

        assert verification is not None
        assert verification.attempts_count == attempt

    # Step 4: Verify OTP has been revoked.
    db_session.refresh(verification)

    assert verification.revoked_at is not None
    assert verification.used_at is None

    # Step 5: Attempt verification with the correct OTP.
    # It must fail because the OTP has already been revoked.

    final_response = api_client.post(
        "/api/v1/auth/otp/verify",
        json={
            "phone_number": phone_number,
            "code": correct_code,
        },
    )

    assert final_response.status_code == 400

    # Step 6: Verify no user was created.
    user_count = db_session.scalar(
        select(func.count(User.id)).where(
            User.phone_number == phone_number,
        )
    )

    assert user_count == 0

    # Step 7: Verify no authentication session exists.
    session_count = db_session.scalar(
        select(func.count(UserSession.id)).join(
            User,
            UserSession.user_id == User.id,
        ).where(
            User.phone_number == phone_number,
        )
    )

    assert session_count == 0

    # OTP request should have generated only one SMS.
    assert len(fake_sms_provider.sent_messages) == 1