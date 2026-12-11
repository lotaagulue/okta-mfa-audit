"""End to end over a recording of the seeded dev org (see okta-mfa-audit-seed).

Expected values are the live run's output, so this pins real Okta behaviour:
Link-header paging, recovery-only email, FastPass via signed_nonce, statuses.
"""

from __future__ import annotations

import httpx
import pytest

from okta_mfa_audit.models import PostureTier as T
from okta_mfa_audit.models import UserPosture
from okta_mfa_audit.okta_client import OktaClient
from okta_mfa_audit.posture import collect_postures, fetch_not_for_mfa
from okta_mfa_audit.summary import Thresholds, summarize
from tests.fixtures_io import replay_transport


@pytest.fixture(scope="module")
def lab() -> tuple[list[UserPosture], dict[str, str]]:
    http = httpx.Client(
        base_url="https://example.okta.com", transport=replay_transport("seeded_lab")
    )
    okta = OktaClient(http)
    not_for_mfa = fetch_not_for_mfa(okta)
    users = collect_postures(okta, page_size=2, not_for_mfa=frozenset(not_for_mfa))
    return users, not_for_mfa


def seed(users: list[UserPosture], slug: str) -> UserPosture:
    return next(u for u in users if u.login == f"mfa-audit-seed-{slug}@example.com")


def test_org_settings_exclude_recovery_only_email_and_inactive_phone(
    lab: tuple[list[UserPosture], dict[str, str]],
) -> None:
    _, not_for_mfa = lab
    assert not_for_mfa["okta_email"] == "allowed for recovery only"
    assert not_for_mfa["phone_number"] == "authenticator inactive"


@pytest.mark.parametrize(
    ("slug", "tier", "status"),
    [
        ("no-mfa", T.NO_MFA, "ACTIVE"),
        ("email-only", T.NO_MFA, "ACTIVE"),  # email is recovery-only in this org
        ("totp", T.MFA_NOT_PHISHING_RESISTANT, "ACTIVE"),
        ("passkey", T.PHISHING_RESISTANT, "ACTIVE"),
        ("fastpass", T.PHISHING_RESISTANT, "ACTIVE"),
        ("staged", T.NO_MFA, "STAGED"),
        ("suspended", T.NO_MFA, "SUSPENDED"),
    ],
)
def test_each_seed_user_lands_in_its_planned_tier(
    lab: tuple[list[UserPosture], dict[str, str]], slug: str, tier: T, status: str
) -> None:
    user = seed(lab[0], slug)
    assert (user.mfa.tier, user.status) == (tier, status)


def test_fastpass_is_recognised_through_the_signed_nonce_factor(
    lab: tuple[list[UserPosture], dict[str, str]],
) -> None:
    [okta_verify] = [e for e in seed(lab[0], "fastpass").mfa.enrollments if e.key == "okta_verify"]
    assert "signed_nonce" in okta_verify.methods


def test_summary_matches_the_live_run(lab: tuple[list[UserPosture], dict[str, str]]) -> None:
    s = summarize(lab[0], Thresholds(max_risky=0, require_phr_groups=("MFA Audit Seed Admins",)))
    assert (s.total_users, s.in_scope, s.risky) == (8, 6, 2)
    assert s.by_tier == {
        T.PHISHING_RESISTANT: 3,
        T.MFA_NOT_PHISHING_RESISTANT: 1,
        T.PHISHABLE_ONLY: 0,
        T.NO_MFA: 2,
    }
    assert s.violations == (
        "2 risky users exceed --max-risky 0",
        "group 'MFA Audit Seed Admins': 1 of 3 in-scope members not phishing-resistant",
    )
