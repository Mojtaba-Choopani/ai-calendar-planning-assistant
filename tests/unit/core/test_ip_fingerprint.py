
import pytest
from pydantic import SecretStr

from app.core.config import settings
from app.core.ip_fingerprint import (
    InvalidIPAddressError,
    fingerprint_ip,
    normalize_ip_address,
    normalize_ip_for_rate_limit,
)

def test_normalize_ipv4():
    result = normalize_ip_address("192.0.2.1")

    assert result == "192.0.2.1"


def test_normalize_ipv6():
    result = normalize_ip_address(
        "2001:0db8:0000:0000:0000:0000:0000:0001"
    )

    assert result == "2001:db8::1"


def test_normalize_ipv4_mapped_ipv6():
    result = normalize_ip_address(
        "::ffff:192.0.2.1"
    )

    assert result == "192.0.2.1"


@pytest.mark.parametrize(
    "ip_address",
    [
        "",
        "not-an-ip",
        "999.999.999.999",
        "fe80::1%eth0",
    ],
)
def test_invalid_ip_addresses_are_rejected(ip_address):
    with pytest.raises(InvalidIPAddressError):
        normalize_ip_address(ip_address)


def test_fingerprint_is_deterministic():
    first = fingerprint_ip("192.0.2.1")
    second = fingerprint_ip("192.0.2.1")

    assert first == second


def test_fingerprint_is_sha256_hex_digest():
    result = fingerprint_ip("192.0.2.1")

    assert len(result) == 64
    assert all(
        character in "0123456789abcdef"
        for character in result
    )


def test_fingerprint_normalizes_equivalent_ipv6_addresses():
    first = fingerprint_ip(
        "2001:0db8:0000:0000:0000:0000:0000:0001"
    )

    second = fingerprint_ip("2001:db8::1")

    assert first == second


def test_fingerprint_normalizes_ipv4_mapped_ipv6():
    ipv4 = fingerprint_ip("192.0.2.1")

    mapped_ipv6 = fingerprint_ip(
        "::ffff:192.0.2.1"
    )

    assert ipv4 == mapped_ipv6


def test_fingerprint_changes_when_secret_changes(monkeypatch):
    monkeypatch.setattr(
        settings,
        "RATE_LIMIT_HASH_SECRET",
        SecretStr("a" * 48),
    )

    first = fingerprint_ip("192.0.2.1")

    monkeypatch.setattr(
        settings,
        "RATE_LIMIT_HASH_SECRET",
        SecretStr("b" * 48),
    )

    second = fingerprint_ip("192.0.2.1")

    assert first != second


def test_ipv4_rate_limit_uses_full_address():
    result = normalize_ip_for_rate_limit(
        "192.0.2.10"
    )

    assert result == "192.0.2.10"


def test_ipv6_rate_limit_uses_64_prefix():
    result = normalize_ip_for_rate_limit(
        "2001:db8:abcd:1234::1"
    )

    assert result == "2001:db8:abcd:1234::/64"


def test_ipv6_addresses_in_same_subnet_share_fingerprint():
    first = fingerprint_ip(
        "2001:db8:abcd:1234::1"
    )

    second = fingerprint_ip(
        "2001:db8:abcd:1234:ffff::2"
    )

    assert first == second


def test_ipv6_addresses_in_different_subnets_have_different_fingerprints():
    first = fingerprint_ip(
        "2001:db8:abcd:1234::1"
    )

    second = fingerprint_ip(
        "2001:db8:abcd:5678::1"
    )

    assert first != second


def test_ipv4_mapped_ipv6_uses_ipv4_identity():
    result = normalize_ip_for_rate_limit(
        "::ffff:192.0.2.10"
    )

    assert result == "192.0.2.10"