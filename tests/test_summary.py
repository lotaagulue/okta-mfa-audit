from __future__ import annotations

import pytest

from okta_mfa_audit.models import PostureTier as T
from okta_mfa_audit.summary import Thresholds, summarize
from tests.builders import user

ORG = [
    user("a@example.com", T.PHISHING_RESISTANT, groups=("Everyone", "Admins")),
    user("b@example.com", T.MFA_NOT_PHISHING_RESISTANT, groups=("Everyone", "Admins")),
    user("c@example.com", T.PHISHABLE_ONLY),
    user("d@example.com", T.NO_MFA, status="LOCKED_OUT"),
    user("e@example.com", T.NO_MFA, status="STAGED"),
    user("f@example.com", T.PHISHABLE_ONLY, status="SUSPENDED"),
]


def test_counts_cover_live_users_by_default() -> None:
    s = summarize(ORG, Thresholds())

    assert s.total_users == 6
    assert s.in_scope == 4  # STAGED and SUSPENDED users can't sign in
    assert s.by_tier == {
        T.PHISHING_RESISTANT: 1,
        T.MFA_NOT_PHISHING_RESISTANT: 1,
        T.PHISHABLE_ONLY: 1,
        T.NO_MFA: 1,
    }
    assert s.risky == 2
    assert s.risky_pct == 50.0
    assert s.passed


def test_include_inactive_brings_staged_and_suspended_into_scope() -> None:
    s = summarize(ORG, Thresholds(include_inactive=True))
    assert (s.in_scope, s.risky) == (6, 4)


def test_empty_org_is_zero_percent_not_a_crash() -> None:
    s = summarize([], Thresholds(max_risky_pct=0))
    assert (s.in_scope, s.risky_pct, s.passed) == (0, 0.0, True)


@pytest.mark.parametrize(("limit", "passed"), [(1, False), (2, True)])
def test_max_risky(limit: int, passed: bool) -> None:
    s = summarize(ORG, Thresholds(max_risky=limit))
    assert s.passed is passed
    if not passed:
        assert s.violations == ("2 risky users exceed --max-risky 1",)


@pytest.mark.parametrize(("limit", "passed"), [(49.9, False), (50.0, True)])
def test_max_risky_pct(limit: float, passed: bool) -> None:
    assert summarize(ORG, Thresholds(max_risky_pct=limit)).passed is passed


def test_required_group_must_be_entirely_phishing_resistant() -> None:
    s = summarize(ORG, Thresholds(require_phr_groups=("Admins",)))
    assert s.violations == ("group 'Admins': 1 of 2 in-scope members not phishing-resistant",)


def test_required_group_that_matches_no_one_fails_closed() -> None:
    s = summarize(ORG, Thresholds(require_phr_groups=("Admnis",)))
    assert s.violations == ("group 'Admnis': no in-scope members found (typo?)",)


def test_violations_accumulate() -> None:
    s = summarize(ORG, Thresholds(max_risky=0, require_phr_groups=("Admins",)))
    assert len(s.violations) == 2
