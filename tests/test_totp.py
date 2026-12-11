import pytest

from okta_mfa_audit.seed import totp

# RFC 6238 Appendix B, SHA-1, secret = ASCII "12345678901234567890" (base32 below)
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # gitleaks:allow (public RFC 6238 test vector)


@pytest.mark.parametrize(
    ("at", "code"),
    [
        (59, "94287082"),
        (1111111109, "07081804"),
        (1111111111, "14050471"),
        (1234567890, "89005924"),
        (2000000000, "69279037"),
        (20000000000, "65353130"),
    ],
)
def test_matches_rfc_6238_vectors(at: int, code: str) -> None:
    assert totp(RFC_SECRET, at=at, digits=8) == code


def test_six_digit_codes_are_the_low_digits() -> None:
    assert totp(RFC_SECRET, at=59) == "287082"


def test_accepts_lowercase_unpadded_secrets() -> None:
    assert totp(RFC_SECRET.lower().rstrip("="), at=59) == "287082"
