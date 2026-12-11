from __future__ import annotations

import pytest

from okta_mfa_audit.classify import classify_user
from okta_mfa_audit.models import FactorClass, PostureTier
from tests.fixtures_io import body


def test_recorded_admin_with_passkey_and_fastpass_is_phishing_resistant() -> None:
    posture = classify_user(
        body("admin_only", "/authenticator-enrollments"), body("admin_only", "/factors")
    )

    assert posture.tier is PostureTier.PHISHING_RESISTANT
    by_key = {e.key: e for e in posture.enrollments}
    assert by_key["webauthn"].factor_class is FactorClass.PHISHING_RESISTANT
    assert by_key["okta_verify"].factor_class is FactorClass.PHISHING_RESISTANT
    assert by_key["okta_verify"].methods == ("signed_nonce", "totp")
    assert by_key["okta_email"].factor_class is FactorClass.PHISHABLE
    assert by_key["okta_password"].factor_class is FactorClass.NOT_MFA
    assert by_key["webauthn"].name == "iCloud Keychain"
    assert by_key["webauthn"].last_verified == "2026-12-11T06:46:50.000Z"


def enrollment(key: str, status: str = "ACTIVE", **extra: str) -> dict[str, str]:
    """Shaped like a recorded /authenticator-enrollments item."""
    return {"key": key, "type": "x", "name": key, "status": status, **extra}


def factor(factor_type: str, status: str = "ACTIVE") -> dict[str, str]:
    return {"factorType": factor_type, "provider": "OKTA", "status": status}


@pytest.mark.parametrize(
    ("keys", "tier"),
    [
        ((), PostureTier.NO_MFA),
        (("okta_password",), PostureTier.NO_MFA),
        (("okta_password", "okta_email"), PostureTier.PHISHABLE_ONLY),
        (("okta_password", "phone_number"), PostureTier.PHISHABLE_ONLY),
        (("okta_password", "okta_email", "google_otp"), PostureTier.MFA_NOT_PHISHING_RESISTANT),
        (("okta_password", "okta_verify"), PostureTier.MFA_NOT_PHISHING_RESISTANT),
        (("okta_password", "phone_number", "webauthn"), PostureTier.PHISHING_RESISTANT),
        (("okta_verify_fastpass",), PostureTier.PHISHING_RESISTANT),
    ],
)
def test_tier_is_the_strongest_active_enrollment(keys: tuple[str, ...], tier: PostureTier) -> None:
    assert classify_user([enrollment(k) for k in keys], []).tier is tier


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        ("webauthn", FactorClass.PHISHING_RESISTANT),
        ("smart_card_idp", FactorClass.PHISHING_RESISTANT),
        ("okta_verify_fastpass", FactorClass.PHISHING_RESISTANT),
        ("okta_verify", FactorClass.OTP_OR_PUSH),
        ("okta_verify_push", FactorClass.OTP_OR_PUSH),
        ("okta_verify_totp", FactorClass.OTP_OR_PUSH),
        ("google_otp", FactorClass.OTP_OR_PUSH),
        ("custom_otp", FactorClass.OTP_OR_PUSH),
        ("custom_app", FactorClass.OTP_OR_PUSH),
        ("duo", FactorClass.OTP_OR_PUSH),
        ("symantec_vip", FactorClass.OTP_OR_PUSH),
        ("rsa_token", FactorClass.OTP_OR_PUSH),
        ("onprem_mfa", FactorClass.OTP_OR_PUSH),
        ("yubikey_token", FactorClass.OTP_OR_PUSH),
        ("phone_number", FactorClass.PHISHABLE),
        ("okta_email", FactorClass.PHISHABLE),
        ("security_question", FactorClass.PHISHABLE),
        ("tac", FactorClass.PHISHABLE),
        ("okta_password", FactorClass.NOT_MFA),
        ("external_idp", FactorClass.UNKNOWN),
        ("nfc_pin", FactorClass.UNKNOWN),
        ("brand_new_authenticator", FactorClass.UNKNOWN),
    ],
)
def test_every_documented_authenticator_key_has_a_class(key: str, expected: FactorClass) -> None:
    [classified] = classify_user([enrollment(key)], []).enrollments
    assert classified.factor_class is expected


def test_okta_verify_without_fastpass_evidence_is_not_phishing_resistant() -> None:
    posture = classify_user(
        [enrollment("okta_verify")], [factor("push"), factor("token:software:totp")]
    )
    assert posture.tier is PostureTier.MFA_NOT_PHISHING_RESISTANT
    assert posture.enrollments[0].methods == ("push", "totp")


def test_inactive_fastpass_factor_does_not_count() -> None:
    posture = classify_user(
        [enrollment("okta_verify")], [factor("signed_nonce", status="NOT_SETUP")]
    )
    assert posture.tier is PostureTier.MFA_NOT_PHISHING_RESISTANT


def test_fastpass_factor_without_an_okta_verify_enrollment_upgrades_nothing() -> None:
    posture = classify_user([enrollment("okta_email")], [factor("signed_nonce")])
    assert posture.tier is PostureTier.PHISHABLE_ONLY


def test_non_active_enrollments_do_not_count_but_are_noted() -> None:
    posture = classify_user(
        [enrollment("okta_email"), enrollment("webauthn", status="PENDING_ACTIVATION")], []
    )
    assert posture.tier is PostureTier.PHISHABLE_ONLY
    assert posture.notes == ("webauthn not counted: status PENDING_ACTIVATION",)


def test_unknown_authenticator_is_noted_and_never_counted() -> None:
    posture = classify_user([enrollment("okta_email"), enrollment("external_idp")], [])
    assert posture.tier is PostureTier.PHISHABLE_ONLY
    assert posture.notes == ("unclassified authenticator: external_idp",)


def test_active_temporary_access_code_is_flagged() -> None:
    posture = classify_user([enrollment("okta_email"), enrollment("tac")], [])
    assert "active temporary access code (MFA bypass until it expires)" in posture.notes


def test_recorded_admin_has_no_notes() -> None:
    posture = classify_user(
        body("admin_only", "/authenticator-enrollments"), body("admin_only", "/factors")
    )
    assert posture.notes == ()


def test_authenticator_not_usable_for_sign_in_is_not_counted_as_mfa() -> None:
    posture = classify_user(
        [enrollment("okta_password"), enrollment("okta_email"), enrollment("phone_number")],
        [],
        not_for_mfa=frozenset({"okta_email"}),
    )
    by_key = {e.key: e.factor_class for e in posture.enrollments}
    assert by_key["okta_email"] is FactorClass.NOT_MFA
    assert by_key["phone_number"] is FactorClass.PHISHABLE
    assert posture.tier is PostureTier.PHISHABLE_ONLY


def test_recovery_only_email_leaves_a_password_plus_email_user_with_no_mfa() -> None:
    posture = classify_user(
        [enrollment("okta_password"), enrollment("okta_email")],
        [],
        not_for_mfa=frozenset({"okta_email"}),
    )
    assert posture.tier is PostureTier.NO_MFA
