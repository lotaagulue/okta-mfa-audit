"""Classify Okta authenticator enrollments by phishing resistance.

Pure functions over raw Okta JSON:
  * /api/v1/users/{id}/authenticator-enrollments is the source of truth for
    what a user has enrolled.
  * /api/v1/users/{id}/factors is used only to see which Okta Verify methods
    exist (push, TOTP, FastPass = signed_nonce), because the enrollment record
    doesn't say. /factors is filtered by enrollment policy, so a missing
    method errs on the strict side.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from okta_mfa_audit.models import Enrollment, FactorClass, MfaPosture, PostureTier

FC = FactorClass

AUTHENTICATOR_CLASSES: Mapping[str, FactorClass] = {
    "webauthn": FC.PHISHING_RESISTANT,
    "smart_card_idp": FC.PHISHING_RESISTANT,
    "okta_verify_fastpass": FC.PHISHING_RESISTANT,
    "okta_verify": FC.OTP_OR_PUSH,  # upgraded when /factors shows signed_nonce
    "okta_verify_push": FC.OTP_OR_PUSH,
    "okta_verify_totp": FC.OTP_OR_PUSH,
    "google_otp": FC.OTP_OR_PUSH,
    "custom_otp": FC.OTP_OR_PUSH,
    "custom_app": FC.OTP_OR_PUSH,
    "duo": FC.OTP_OR_PUSH,
    "symantec_vip": FC.OTP_OR_PUSH,
    "rsa_token": FC.OTP_OR_PUSH,
    "onprem_mfa": FC.OTP_OR_PUSH,
    "yubikey_token": FC.OTP_OR_PUSH,
    "phone_number": FC.PHISHABLE,
    "okta_email": FC.PHISHABLE,
    "security_question": FC.PHISHABLE,
    "tac": FC.PHISHABLE,
    "okta_password": FC.NOT_MFA,
}

OKTA_VERIFY_FACTOR_METHODS: Mapping[str, str] = {
    "signed_nonce": "signed_nonce",
    "push": "push",
    "token:software:totp": "totp",
}


def classify_user(
    enrollments: Iterable[Mapping[str, Any]],
    factors: Iterable[Mapping[str, Any]],
    *,
    not_for_mfa: frozenset[str] = frozenset(),
) -> MfaPosture:
    """``not_for_mfa``: authenticator keys the org doesn't allow for sign-in
    (inactive, or allowedFor recovery/none); their enrollments are NOT_MFA."""
    ov_methods = _okta_verify_methods(factors)
    classified = tuple(_enrollment(raw, ov_methods, not_for_mfa) for raw in enrollments)
    active = [e for e in classified if e.status == "ACTIVE"]
    return MfaPosture(
        tier=_tier(e.factor_class for e in active),
        enrollments=classified,
        notes=tuple(_notes(classified)),
    )


def _notes(enrollments: Iterable[Enrollment]) -> Iterable[str]:
    for e in enrollments:
        if e.status != "ACTIVE":
            yield f"{e.key} not counted: status {e.status}"
        elif e.factor_class is FC.UNKNOWN:
            yield f"unclassified authenticator: {e.key}"
        elif e.key == "tac":
            yield "active temporary access code (MFA bypass until it expires)"


def _okta_verify_methods(factors: Iterable[Mapping[str, Any]]) -> tuple[str, ...]:
    found = {
        OKTA_VERIFY_FACTOR_METHODS[f["factorType"]]
        for f in factors
        if f.get("status") == "ACTIVE" and f.get("factorType") in OKTA_VERIFY_FACTOR_METHODS
    }
    return tuple(sorted(found))


def _enrollment(
    raw: Mapping[str, Any], ov_methods: tuple[str, ...], not_for_mfa: frozenset[str]
) -> Enrollment:
    key = str(raw.get("key", ""))
    factor_class = AUTHENTICATOR_CLASSES.get(key, FC.UNKNOWN)
    methods: tuple[str, ...] = ()
    if key == "okta_verify":
        methods = ov_methods
        if "signed_nonce" in ov_methods:
            factor_class = FC.PHISHING_RESISTANT
    if key in not_for_mfa:
        factor_class = FC.NOT_MFA
    return Enrollment(
        key=key,
        type=str(raw.get("type", "")),
        name=str(raw.get("name", "")),
        status=str(raw.get("status", "")),
        factor_class=factor_class,
        methods=methods,
        created=raw.get("created"),
        last_verified=raw.get("lastVerified"),
    )


def _tier(classes: Iterable[FactorClass]) -> PostureTier:
    present = set(classes)
    if FC.PHISHING_RESISTANT in present:
        return PostureTier.PHISHING_RESISTANT
    if FC.OTP_OR_PUSH in present:
        return PostureTier.MFA_NOT_PHISHING_RESISTANT
    if FC.PHISHABLE in present:
        return PostureTier.PHISHABLE_ONLY
    return PostureTier.NO_MFA
