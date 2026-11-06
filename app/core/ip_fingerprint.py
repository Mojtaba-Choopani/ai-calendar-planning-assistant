
import hashlib
import hmac
import ipaddress

from app.core.config import settings


class InvalidIPAddressError(ValueError):
    """Raised when an IP address is invalid or unsupported."""


def normalize_ip_address(value: str) -> str:
    """
    Validate and normalize an IPv4 or IPv6 address.

    IPv6 addresses are converted to canonical compressed form.
    IPv4-mapped IPv6 addresses are normalized to IPv4.
    Scoped IPv6 addresses are not supported.
    """

    if not isinstance(value, str) or not value.strip():
        raise InvalidIPAddressError("Invalid IP address.")

    try:
        address = ipaddress.ip_address(value.strip())

    except ValueError:
        raise InvalidIPAddressError(
            "Invalid IP address."
        ) from None

    if (
        isinstance(address, ipaddress.IPv6Address)
        and address.scope_id is not None
    ):
        raise InvalidIPAddressError(
            "Scoped IPv6 addresses are not supported."
        )

    if (
        isinstance(address, ipaddress.IPv6Address)
        and address.ipv4_mapped is not None
    ):
        address = address.ipv4_mapped

    return address.compressed


def normalize_ip_for_rate_limit(value: str) -> str:
    """
    Normalize an IP address into its rate-limiting identity.

    IPv4:
        Uses the complete IPv4 address.

    IPv6:
        Uses the /64 network prefix.

    IPv4-mapped IPv6:
        Uses the normalized IPv4 address.
    """

    normalized_ip = normalize_ip_address(value)

    address = ipaddress.ip_address(normalized_ip)

    if isinstance(address, ipaddress.IPv6Address):
        network = ipaddress.ip_network(
            f"{address}/64",
            strict=False,
        )

        return str(network)

    return address.compressed


def fingerprint_ip(ip_address: str) -> str:
    """
    Generate a deterministic HMAC-SHA256 fingerprint.

    The original IP address is never stored or logged.
    IPv6 addresses are grouped by their /64 network.
    """

    normalized_identity = normalize_ip_for_rate_limit(
        ip_address
    )

    secret = settings.RATE_LIMIT_HASH_SECRET.get_secret_value()

    payload = (
        f"otp-rate-limit:ip:v2:{normalized_identity}"
    ).encode("utf-8")

    return hmac.new(
        secret.encode("utf-8"),
        payload,
        hashlib.sha256,
    ).hexdigest()