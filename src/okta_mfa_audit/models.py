"""Domain model for a user's MFA posture."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class FactorClass(StrEnum):
    """How strong one authenticator enrollment is against phishing."""

    PHISHING_RESISTANT = "phishing_resistant"  # origin-bound: FIDO2/WebAuthn, FastPass, PIV
    OTP_OR_PUSH = "otp_or_push"  # real second factor, but a phishing proxy can relay it
    PHISHABLE = "phishable"  # SMS, voice, email, security question, temporary access code
    NOT_MFA = "not_mfa"  # password: a knowledge factor, never counted as MFA
    UNKNOWN = "unknown"  # not in the classification table; reported, never counted


class PostureTier(StrEnum):
    """A user's overall posture: the strongest ACTIVE enrollment they have."""

    PHISHING_RESISTANT = "phishing_resistant"
    MFA_NOT_PHISHING_RESISTANT = "mfa_not_phishing_resistant"
    PHISHABLE_ONLY = "phishable_only"
    NO_MFA = "no_mfa"


@dataclass(frozen=True)
class Enrollment:
    key: str
    type: str
    name: str
    status: str
    factor_class: FactorClass
    methods: tuple[str, ...] = ()
    created: str | None = None
    last_verified: str | None = None


@dataclass(frozen=True)
class MfaPosture:
    tier: PostureTier
    enrollments: tuple[Enrollment, ...]
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class UserPosture:
    user_id: str
    login: str
    status: str
    groups: tuple[str, ...]
    mfa: MfaPosture
