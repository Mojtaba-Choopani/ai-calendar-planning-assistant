
from app.application.ports.sms_provider import SmsProvider
from app.core.config import settings
from app.infrastructure.notification.sms.console_provider import (
    ConsoleSmsProvider,
)


def get_sms_provider() -> SmsProvider:
    """Return the configured SMS provider."""

    if settings.SMS_PROVIDER == "console":
        if settings.APP_ENV != "development":
            raise RuntimeError(
                "Console SMS provider is allowed only "
                "in the development environment."
            )

        return ConsoleSmsProvider()

    raise RuntimeError(
        f"Unsupported SMS provider: {settings.SMS_PROVIDER}"
    )
