
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1]),
)

from sqlalchemy import delete, select

from app.application.services.otp_service import OtpService
from app.infrastructure.database.models.user import VerificationCode
from app.infrastructure.database.session import SessionLocal
from app.infrastructure.notification.sms.factory import get_sms_provider
from app.core.ip_fingerprint import fingerprint_ip

TEST_PHONE = "+999123456789"


def main() -> None:
    logging.basicConfig(level=logging.WARNING)

    with SessionLocal() as db:
        try:
            service = OtpService(
                db=db,
                sms_provider=get_sms_provider(),
            )

            service.request_code(
                TEST_PHONE,
                client_ip="192.0.2.10",
            )

            record = db.scalar(
                select(VerificationCode)
                .where(
                    VerificationCode.phone_number == TEST_PHONE
                )
                .order_by(VerificationCode.created_at.desc())
                .limit(1)
            )

            assert record is not None, "OTP record was not saved"
            assert record.request_ip_hash is not None

            assert record.request_ip_hash == fingerprint_ip(
                "192.0.2.10"
            )
            assert record.user_id is None, "Unexpected user was linked"
            assert len(record.code_hash) == 64, "Invalid HMAC digest"
            assert record.attempts_count == 0
            assert record.used_at is None
            assert record.revoked_at is None

            now = datetime.now(timezone.utc).replace(tzinfo=None)
            assert record.expires_at > now, "OTP is already expired"

            print("OTP request: successful")
            print("New-user flow: supported")
            print("HMAC digest: stored")
            print("Expiration: valid")
            print("Initial attempts: 0")
            print("OTP record: active")

        finally:
            # Remove only the synthetic test record.
            db.execute(
                delete(VerificationCode).where(
                    VerificationCode.phone_number == TEST_PHONE
                )
            )
            db.commit()

            print("Test record cleanup: successful")


if __name__ == "__main__":
    main()
