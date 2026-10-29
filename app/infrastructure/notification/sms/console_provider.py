
import logging

from app.application.ports.sms_provider import SmsProvider


logger = logging.getLogger(__name__)


def _mask_phone_number(phone_number: str) -> str:
    """Mask a phone number before writing it to logs."""
    if len(phone_number) <= 4:
        return "****"

    return f"***{phone_number[-4:]}"


class ConsoleSmsProvider:
    """Development-only SMS provider.

    This adapter does not send real SMS messages.
    It writes the message to the local application log.
    """

    def send(
    self,
    *,
    to: str,
    message: str,
    ) -> None:
        logger.warning(
            "[DEV SMS - NOT SENT] recipient=%s message=%s",
            _mask_phone_number(to),
            message,
        )
