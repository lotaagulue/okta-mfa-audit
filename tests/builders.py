from __future__ import annotations

from okta_mfa_audit.models import Enrollment, FactorClass, MfaPosture, PostureTier, UserPosture


def user(
    login: str,
    tier: PostureTier,
    *,
    status: str = "ACTIVE",
    groups: tuple[str, ...] = ("Everyone",),
    enrollments: tuple[Enrollment, ...] = (),
    notes: tuple[str, ...] = (),
) -> UserPosture:
    return UserPosture(
        user_id=f"00u{login.split('@')[0]}",
        login=login,
        status=status,
        groups=groups,
        mfa=MfaPosture(tier=tier, enrollments=enrollments, notes=notes),
    )


def enrolled(
    key: str, factor_class: FactorClass, *, status: str = "ACTIVE", methods: tuple[str, ...] = ()
) -> Enrollment:
    return Enrollment(
        key=key, type="x", name=key, status=status, factor_class=factor_class, methods=methods
    )
