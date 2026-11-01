
import re
import secrets

import pytest

from sqlalchemy import select

from app.application.services.otp_service import OTP_TYPE

from app.core.tokens import (
    decode_access_token,
    hash_refresh_token,
)

from app.infrastructure.database.models.user import (
    User,
    UserSession,
    VerificationCode,
)


pytestmark = pytest.mark.integration


def generate_test_phone() -> str:
    """Generate a unique valid phone number."""

    suffix = secrets.randbelow(10_000_000)

    return f"+98912{suffix:07d}"


def test_new_user_registration_end_to_end(
    api_client,
    db_session,
    fake_sms_provider,
):
    """
    Test the complete new-user registration flow:

    1. Request OTP.
    2. Receive OTP through fake SMS.
    3. Verify OTP through API.
    4. Create user in PostgreSQL.
    5. Create authentication session.
    """

    phone_number = generate_test_phone()

    # --------------------------------------------------
    # Step 1: Request OTP
    # --------------------------------------------------

    request_response = api_client.post(
        "/api/v1/auth/otp/request",
        json={
            "phone_number": phone_number,
        },
    )

    assert request_response.status_code == 202

    assert request_response.json() == {
        "message": (
            "If the request is eligible, "
            "a verification code will be sent."
        )
    }

    # --------------------------------------------------
    # Step 2: Retrieve OTP from fake SMS provider
    # --------------------------------------------------

    assert len(fake_sms_provider.sent_messages) == 1

    sms_message = fake_sms_provider.sent_messages[0]

    assert sms_message["to"] == phone_number

    match = re.search(
        r"\b(\d{6})\b",
        sms_message["message"],
    )

    assert match is not None

    otp_code = match.group(1)

    # --------------------------------------------------
    # Step 3: Verify OTP through API
    # --------------------------------------------------

    verify_response = api_client.post(
        "/api/v1/auth/otp/verify",
        json={
            "phone_number": phone_number,
            "code": otp_code,
        },
        headers={
            "User-Agent": "integration-test",
        },
    )

    assert verify_response.status_code == 200

    response_data = verify_response.json()

    assert response_data["access_token"]
    assert response_data["refresh_token"]
    assert response_data["token_type"] == "bearer"
    assert response_data["expires_in"] > 0
    assert response_data["is_new_user"] is True

    # --------------------------------------------------
    # Step 4: Verify user in PostgreSQL
    # --------------------------------------------------

    user = db_session.scalar(
        select(User).where(
            User.phone_number == phone_number
        )
    )

    assert user is not None
    assert user.is_active is True
    assert user.is_phone_verified is True

    # --------------------------------------------------
    # Step 5: Verify OTP consumption
    # --------------------------------------------------

    verification = db_session.scalar(
        select(VerificationCode).where(
            VerificationCode.phone_number == phone_number,
            VerificationCode.type == OTP_TYPE,
        )
    )

    assert verification is not None
    assert verification.used_at is not None
    assert verification.revoked_at is None
    assert verification.user_id == user.id

    # --------------------------------------------------
    # Step 6: Verify session creation
    # --------------------------------------------------

    user_session = db_session.scalar(
        select(UserSession).where(
            UserSession.user_id == user.id
        )
    )

    assert user_session is not None
    assert user_session.revoked_at is None

    assert (
        user_session.refresh_token_hash
        == hash_refresh_token(
            response_data["refresh_token"]
        )
    )

    # --------------------------------------------------
    # Step 7: Verify access token claims
    # --------------------------------------------------

    claims = decode_access_token(
        response_data["access_token"]
    )

    assert claims["sub"] == str(user.id)
    assert claims["sid"] == str(user_session.id)
