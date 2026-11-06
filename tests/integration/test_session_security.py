
import re
import secrets
from uuid import UUID

import pytest

from sqlalchemy import select

from app.core.tokens import (
    decode_access_token,
    hash_refresh_token,
)

from app.infrastructure.database.models.user import UserSession

from datetime import datetime, timedelta, timezone


pytestmark = pytest.mark.integration


def generate_test_phone() -> str:
    """Generate a unique valid phone number."""

    suffix = secrets.randbelow(10_000_000)

    return f"+98912{suffix:07d}"


def authenticate_user(api_client, fake_sms_provider):
    """Register a new user and return authentication tokens."""

    phone_number = generate_test_phone()

    # Request OTP.
    request_response = api_client.post(
        "/api/v1/auth/otp/request",
        json={
            "phone_number": phone_number,
        },
    )

    assert request_response.status_code == 202

    assert len(fake_sms_provider.sent_messages) == 1

    # Extract OTP from fake SMS.
    sms_message = fake_sms_provider.sent_messages[0]

    match = re.search(
        r"\b(\d{6})\b",
        sms_message["message"],
    )

    assert match is not None

    otp_code = match.group(1)

    # Verify OTP and authenticate.
    verify_response = api_client.post(
        "/api/v1/auth/otp/verify",
        json={
            "phone_number": phone_number,
            "code": otp_code,
        },
    )

    assert verify_response.status_code == 200

    return verify_response.json()


def test_refresh_token_rotation(
    api_client,
    db_session,
    fake_sms_provider,
):
    """
    Verify successful refresh-token rotation.

    The old refresh token must be replaced with a new one,
    while the existing session remains unchanged.
    """

    # Step 1: Authenticate user.
    original_tokens = authenticate_user(
        api_client,
        fake_sms_provider,
    )

    original_access_token = original_tokens["access_token"]
    original_refresh_token = original_tokens["refresh_token"]

    # Step 2: Decode original access token.
    original_claims = decode_access_token(
        original_access_token
    )

    user_id = UUID(original_claims["sub"])
    session_id = UUID(original_claims["sid"])

    # Step 3: Retrieve existing session.
    user_session = db_session.get(
        UserSession,
        session_id,
    )

    assert user_session is not None
    assert user_session.user_id == user_id
    assert user_session.revoked_at is None

    original_expiry = user_session.expires_at

    assert (
        user_session.refresh_token_hash
        == hash_refresh_token(original_refresh_token)
    )

    # Step 4: Request token refresh.
    refresh_response = api_client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": original_refresh_token,
        },
    )

    assert refresh_response.status_code == 200

    refreshed_tokens = refresh_response.json()

    # Step 5: Verify new tokens.
    new_access_token = refreshed_tokens["access_token"]
    new_refresh_token = refreshed_tokens["refresh_token"]

    assert new_access_token
    assert new_refresh_token

    assert new_access_token != original_access_token
    assert new_refresh_token != original_refresh_token

    assert refreshed_tokens["token_type"] == "bearer"
    assert refreshed_tokens["expires_in"] > 0

    # Step 6: Verify new access-token claims.
    new_claims = decode_access_token(new_access_token)

    assert new_claims["sub"] == str(user_id)
    assert new_claims["sid"] == str(session_id)

    # Step 7: Verify database state.
    db_session.refresh(user_session)

    assert (
        user_session.refresh_token_hash
        == hash_refresh_token(new_refresh_token)
    )

    assert (
        user_session.refresh_token_hash
        != hash_refresh_token(original_refresh_token)
    )

    # Step 8: Verify session was not replaced or revoked.
    assert user_session.id == session_id
    assert user_session.user_id == user_id
    assert user_session.revoked_at is None

    # Session expiration is absolute, not sliding.
    assert user_session.expires_at == original_expiry


def test_reused_refresh_token_is_rejected_without_revoking_session(
    api_client,
    db_session,
    fake_sms_provider,
):
    """
    Reject a previously rotated refresh token.

    The currently valid refresh token must remain usable.
    """

    # Step 1: Authenticate user.
    original_tokens = authenticate_user(
        api_client,
        fake_sms_provider,
    )

    old_refresh_token = original_tokens["refresh_token"]

    original_claims = decode_access_token(
        original_tokens["access_token"]
    )

    session_id = UUID(original_claims["sid"])

    # Step 2: Rotate the original refresh token.
    first_refresh_response = api_client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": old_refresh_token,
        },
    )

    assert first_refresh_response.status_code == 200

    first_refresh_data = first_refresh_response.json()

    current_refresh_token = first_refresh_data["refresh_token"]

    assert current_refresh_token != old_refresh_token

    # Step 3: Retrieve the existing session.
    user_session = db_session.get(
        UserSession,
        session_id,
    )

    assert user_session is not None

    assert user_session.revoked_at is None

    assert (
        user_session.refresh_token_hash
        == hash_refresh_token(current_refresh_token)
    )

    # Step 4: Attempt to reuse the old refresh token.
    reuse_response = api_client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": old_refresh_token,
        },
    )

    assert reuse_response.status_code == 401

    assert reuse_response.json()["detail"] == (
        "Invalid or expired refresh token."
    )

    # Step 5: Verify session was not revoked.
    db_session.refresh(user_session)

    assert user_session.revoked_at is None

    assert (
        user_session.refresh_token_hash
        == hash_refresh_token(current_refresh_token)
    )

    # Step 6: Verify the current refresh token still works.
    valid_refresh_response = api_client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": current_refresh_token,
        },
    )

    assert valid_refresh_response.status_code == 200

    new_tokens = valid_refresh_response.json()

    assert new_tokens["access_token"]
    assert new_tokens["refresh_token"]

    assert new_tokens["refresh_token"] != current_refresh_token

    # Step 7: Verify the latest token is stored.
    db_session.refresh(user_session)

    assert user_session.revoked_at is None

    assert (
        user_session.refresh_token_hash
        == hash_refresh_token(new_tokens["refresh_token"])
    )


def test_invalid_refresh_token_is_rejected_without_revoking_session(
    api_client,
    db_session,
    fake_sms_provider,
):
    """
    Reject a refresh token with a valid session ID
    but an incorrect secret.
    """

    # Step 1: Authenticate user.
    tokens = authenticate_user(
        api_client,
        fake_sms_provider,
    )

    original_refresh_token = tokens["refresh_token"]

    claims = decode_access_token(tokens["access_token"])

    session_id = UUID(claims["sid"])

    # Step 2: Retrieve the existing session.
    user_session = db_session.get(
        UserSession,
        session_id,
    )

    assert user_session is not None
    assert user_session.revoked_at is None

    original_hash = hash_refresh_token(
        original_refresh_token
    )

    assert user_session.refresh_token_hash == original_hash

    # Step 3: Generate a structurally valid but incorrect token.
    invalid_refresh_token = (
        f"{session_id}.{secrets.token_urlsafe(48)}"
    )

    assert invalid_refresh_token != original_refresh_token

    # Step 4: Submit the invalid token.
    invalid_response = api_client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": invalid_refresh_token,
        },
    )

    assert invalid_response.status_code == 401

    assert invalid_response.json()["detail"] == (
        "Invalid or expired refresh token."
    )

    # Step 5: Verify session remains active.
    db_session.refresh(user_session)

    assert user_session.revoked_at is None

    assert user_session.refresh_token_hash == original_hash

    # Step 6: Verify original refresh token still works.
    valid_response = api_client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": original_refresh_token,
        },
    )

    assert valid_response.status_code == 200

    new_tokens = valid_response.json()

    assert new_tokens["access_token"]
    assert new_tokens["refresh_token"]

    assert new_tokens["refresh_token"] != original_refresh_token

    # Step 7: Verify database contains the latest hash.
    db_session.refresh(user_session)

    assert user_session.revoked_at is None

    assert user_session.refresh_token_hash == (
        hash_refresh_token(new_tokens["refresh_token"])
    )


def test_expired_session_rejects_refresh_token(
    api_client,
    db_session,
    fake_sms_provider,
):
    """
    Reject refresh requests when the associated session
    has already expired.
    """

    # Step 1: Authenticate user.
    tokens = authenticate_user(
        api_client,
        fake_sms_provider,
    )

    refresh_token = tokens["refresh_token"]

    claims = decode_access_token(tokens["access_token"])

    session_id = UUID(claims["sid"])

    # Step 2: Retrieve the session.
    user_session = db_session.get(
        UserSession,
        session_id,
    )

    assert user_session is not None
    assert user_session.revoked_at is None

    original_hash = user_session.refresh_token_hash

    # Step 3: Force session expiration.
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    user_session.expires_at = now - timedelta(seconds=1)

    # Persist the change inside the test's outer transaction.
    # This is important because SessionService rolls back
    # its transaction when refresh validation fails.
    db_session.commit()

    # Step 4: Attempt to refresh the expired session.
    response = api_client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": refresh_token,
        },
    )

    assert response.status_code == 401

    assert response.json()["detail"] == (
        "Invalid or expired refresh token."
    )

    # Step 5: Verify session remains expired.
    db_session.refresh(user_session)

    assert user_session.expires_at <= now

    # Step 6: Verify session was not automatically extended.
    assert user_session.revoked_at is None

    # Step 7: Verify refresh-token hash was not rotated.
    assert user_session.refresh_token_hash == original_hash

    # Step 8: Verify no new token was issued.
    assert response.status_code != 200


def test_logout_revokes_current_session(
    api_client,
    db_session,
    fake_sms_provider,
):
    """Verify that logout revokes the authenticated session."""

    # Step 1: Authenticate user.
    tokens = authenticate_user(
        api_client,
        fake_sms_provider,
    )

    access_token = tokens["access_token"]

    # Step 2: Extract session ID.
    claims = decode_access_token(access_token)

    session_id = UUID(claims["sid"])

    # Step 3: Retrieve session from PostgreSQL.
    user_session = db_session.get(
        UserSession,
        session_id,
    )

    assert user_session is not None
    assert user_session.revoked_at is None

    original_refresh_hash = user_session.refresh_token_hash

    # Step 4: Send logout request.
    logout_response = api_client.post(
        "/api/v1/auth/logout",
        headers={
            "Authorization": f"Bearer {access_token}",
        },
    )

    assert logout_response.status_code == 200

    assert logout_response.json() == {
        "message": "Successfully logged out."
    }

    # Step 5: Verify session revocation.
    db_session.refresh(user_session)

    assert user_session.revoked_at is not None

    # Step 6: Verify refresh-token hash was not modified.
    assert (
        user_session.refresh_token_hash
        == original_refresh_hash
    )

    # Step 7: Verify session remains revoked.
    assert user_session.id == session_id


def test_access_token_is_rejected_after_logout(
    api_client,
    db_session,
    fake_sms_provider,
):
    """
    Verify that an access token becomes unusable
    immediately after its session is revoked.
    """

    # Step 1: Authenticate user.
    tokens = authenticate_user(
        api_client,
        fake_sms_provider,
    )

    access_token = tokens["access_token"]

    headers = {
        "Authorization": f"Bearer {access_token}",
    }

    # Step 2: Verify access before logout.
    protected_response = api_client.get(
        "/api/v1/users/me",
        headers=headers,
    )

    assert protected_response.status_code == 200

    # Step 3: Extract session ID.
    claims = decode_access_token(access_token)

    session_id = UUID(claims["sid"])

    user_session = db_session.get(
        UserSession,
        session_id,
    )

    assert user_session is not None
    assert user_session.revoked_at is None

    # Step 4: Logout.
    logout_response = api_client.post(
        "/api/v1/auth/logout",
        headers=headers,
    )

    assert logout_response.status_code == 200

    # Step 5: Verify session was revoked.
    db_session.refresh(user_session)

    assert user_session.revoked_at is not None

    # Step 6: Reuse the original access token.
    rejected_response = api_client.get(
        "/api/v1/users/me",
        headers=headers,
    )

    assert rejected_response.status_code == 401

    assert rejected_response.json()["detail"] == (
        "Invalid or expired access token."
    )


def test_refresh_token_is_rejected_after_logout(
    api_client,
    db_session,
    fake_sms_provider,
):
    """
    Verify that a revoked session cannot be refreshed
    after the user logs out.
    """

    # Step 1: Authenticate user.
    tokens = authenticate_user(
        api_client,
        fake_sms_provider,
    )

    access_token = tokens["access_token"]
    refresh_token = tokens["refresh_token"]

    # Step 2: Retrieve session.
    claims = decode_access_token(access_token)

    session_id = UUID(claims["sid"])

    user_session = db_session.get(
        UserSession,
        session_id,
    )

    assert user_session is not None
    assert user_session.revoked_at is None

    original_refresh_hash = user_session.refresh_token_hash

    assert original_refresh_hash == hash_refresh_token(
        refresh_token
    )

    # Step 3: Logout.
    logout_response = api_client.post(
        "/api/v1/auth/logout",
        headers={
            "Authorization": f"Bearer {access_token}",
        },
    )

    assert logout_response.status_code == 200

    # Step 4: Verify session revocation.
    db_session.refresh(user_session)

    assert user_session.revoked_at is not None

    # Step 5: Attempt refresh after logout.
    refresh_response = api_client.post(
        "/api/v1/auth/refresh",
        json={
            "refresh_token": refresh_token,
        },
    )

    assert refresh_response.status_code == 401

    assert refresh_response.json()["detail"] == (
        "Invalid or expired refresh token."
    )

    # Step 6: Verify session remains revoked.
    db_session.refresh(user_session)

    assert user_session.revoked_at is not None

    # Step 7: Verify refresh-token hash was not changed.
    assert (
        user_session.refresh_token_hash
        == original_refresh_hash
    )