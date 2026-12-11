"""Org-level counts and CI threshold evaluation (pure)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from okta_mfa_audit.models import PostureTier, UserPosture

# Users who can sign in right now. STAGED/PROVISIONED (never activated) and
# SUSPENDED users are reported but only counted with include_inactive.
LIVE_STATUSES = frozenset({"ACTIVE", "RECOVERY", "PASSWORD_EXPIRED", "LOCKED_OUT"})
RISKY_TIERS = frozenset({PostureTier.NO_MFA, PostureTier.PHISHABLE_ONLY})


@dataclass(frozen=True)
class Thresholds:
    max_risky: int | None = None
    max_risky_pct: float | None = None
    require_phr_groups: tuple[str, ...] = ()
    include_inactive: bool = False


@dataclass(frozen=True)
class Summary:
    total_users: int
    in_scope: int
    by_tier: dict[PostureTier, int]
    risky: int
    risky_pct: float
    thresholds: Thresholds
    violations: tuple[str, ...] = field(default=())

    @property
    def passed(self) -> bool:
        return not self.violations


def in_scope(user: UserPosture, thresholds: Thresholds) -> bool:
    return thresholds.include_inactive or user.status in LIVE_STATUSES


def is_risky(user: UserPosture, thresholds: Thresholds) -> bool:
    return in_scope(user, thresholds) and user.mfa.tier in RISKY_TIERS


def summarize(users: Sequence[UserPosture], thresholds: Thresholds) -> Summary:
    scoped = [u for u in users if in_scope(u, thresholds)]
    risky = sum(1 for u in scoped if u.mfa.tier in RISKY_TIERS)
    risky_pct = round(100.0 * risky / len(scoped), 1) if scoped else 0.0
    return Summary(
        total_users=len(users),
        in_scope=len(scoped),
        by_tier={tier: sum(1 for u in scoped if u.mfa.tier is tier) for tier in PostureTier},
        risky=risky,
        risky_pct=risky_pct,
        thresholds=thresholds,
        violations=tuple(_violations(scoped, risky, risky_pct, thresholds)),
    )


def _violations(
    scoped: Sequence[UserPosture], risky: int, risky_pct: float, t: Thresholds
) -> list[str]:
    found = []
    if t.max_risky is not None and risky > t.max_risky:
        found.append(f"{risky} risky users exceed --max-risky {t.max_risky}")
    if t.max_risky_pct is not None and risky_pct > t.max_risky_pct:
        found.append(f"{risky_pct}% risky users exceeds --max-risky-pct {t.max_risky_pct}")
    for group in t.require_phr_groups:
        members = [u for u in scoped if group in u.groups]
        if not members:
            found.append(f"group {group!r}: no in-scope members found (typo?)")
            continue
        weak = sum(1 for u in members if u.mfa.tier is not PostureTier.PHISHING_RESISTANT)
        if weak:
            found.append(
                f"group {group!r}: {weak} of {len(members)} in-scope members not phishing-resistant"
            )
    return found
