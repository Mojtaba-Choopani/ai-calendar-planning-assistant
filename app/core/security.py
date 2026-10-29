
import hashlib
import hmac
import secrets

from app.core.config import settings


OTP_CODE_LENGTH = 6


def generate_otp_code() -> str:
    """Generate a cryptographically secure six-digit OTP."""
    return f"{secrets.randbelow(10 ** OTP_CODE_LENGTH):06d}"


def hash_otp_code(
    *,
    phone_number: str,
    code: str,
    otp_type: str,
) -> str:
    """Create a keyed HMAC digest for a phone verification code."""

    payload = f"{otp_type}:{phone_number}:{code}".encode("utf-8")

    return hmac.new(
        settings.OTP_SECRET_KEY.encode("utf-8"),
        payload,
        hashlib.sha256,
    ).hexdigest()


def verify_otp_code(
    *,
    phone_number: str,
    code: str,
    otp_type: str,
    expected_hash: str,
) -> bool:
    """Verify an OTP using a constant-time digest comparison."""

    if (
        len(code) != OTP_CODE_LENGTH
        or not code.isascii()
        or not code.isdigit()
    ):
        return False

    candidate_hash = hash_otp_code(
        phone_number=phone_number,
        code=code,
        otp_type=otp_type,
    )

    return hmac.compare_digest(candidate_hash, expected_hash)
