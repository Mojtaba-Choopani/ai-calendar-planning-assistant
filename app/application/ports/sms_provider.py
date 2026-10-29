
from typing import Protocol


class SmsProvider(Protocol):
    """Contract for sending SMS messages."""

    def send(
        self,
        *,
        to: str,
        message: str,
    ) -> None:
        """Send a message to the specified phone number."""
        ...
