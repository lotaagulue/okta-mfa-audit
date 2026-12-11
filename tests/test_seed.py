from __future__ import annotations

import json
import re

import pytest

from okta_mfa_audit.config import ConfigError
from okta_mfa_audit.models import PostureTier as T
from okta_mfa_audit.okta_client import OktaClient
from okta_mfa_audit.posture import collect_postures
from okta_mfa_audit.seed import (
    ADMINS_GROUP,
    SEED_GROUP,
    SEED_USERS,
    apply_seed,
    check_dev_org,
    login_for,
    teardown_seed,
)
from tests.fake_org import FakeOrg

MANUAL_PASSWORD = "Correct-Horse-Battery-9"
CREATOR_EMAIL = "creator@creator.example.net"  # matches FakeOrg.creator_email_domain


class Prompt:
    def __init__(self, answer: str = MANUAL_PASSWORD) -> None:
        self.answer = answer
        self.calls = 0

    def __call__(self) -> str:
        self.calls += 1
        return self.answer


def seed(org: FakeOrg, prompt: Prompt | None = None, log: list[str] | None = None) -> None:
    apply_seed(
        OktaClient(org.client()),
        prompt_password=prompt or Prompt(),
        clock=lambda: org.now,
        creator_email=CREATOR_EMAIL,
        log=(log if log is not None else []).append,
    )


def test_seeded_org_audits_to_the_planned_tiers() -> None:
    org = FakeOrg()
    seed(org)

    postures = {p.login: p for p in collect_postures(OktaClient(org.client()))}

    expected = {
        "no-mfa": (T.NO_MFA, "ACTIVE"),
        "email-only": (T.PHISHABLE_ONLY, "ACTIVE"),
        "sms": (T.PHISHABLE_ONLY, "ACTIVE"),
        "totp": (T.MFA_NOT_PHISHING_RESISTANT, "ACTIVE"),
        "staged": (T.NO_MFA, "STAGED"),
        "suspended": (T.PHISHABLE_ONLY, "SUSPENDED"),
        # Hand-enrolled later; until then only password + auto-enrolled email.
        "passkey": (T.PHISHABLE_ONLY, "ACTIVE"),
        "fastpass": (T.PHISHABLE_ONLY, "ACTIVE"),
    }
    assert {slug for slug in expected} == {u.slug for u in SEED_USERS}
    for slug, (tier, status) in expected.items():
        p = postures[login_for(slug)]
        assert (p.mfa.tier, p.status) == (tier, status), slug
        assert SEED_GROUP in p.groups


def test_admins_group_mixes_strong_and_weak_users_for_the_threshold_demo() -> None:
    org = FakeOrg()
    seed(org)
    admins = {
        u["profile"]["login"]
        for u in org.users.values()
        if ADMINS_GROUP in org.group_names(u["id"])
    }
    assert admins == {login_for("passkey"), login_for("fastpass"), login_for("sms")}


def test_automated_users_get_unique_random_passwords_and_manual_users_the_prompted_one() -> None:
    org = FakeOrg()
    log: list[str] = []
    prompt = Prompt()
    seed(org, prompt, log)

    by_slug = {s.slug: org.passwords.get(org.by_login(login_for(s.slug))["id"]) for s in SEED_USERS}
    assert prompt.calls == 1
    assert by_slug["passkey"] == by_slug["fastpass"] == MANUAL_PASSWORD
    assert by_slug["staged"] is None, "staged users are created without credentials"
    automated = [
        pw for slug, pw in by_slug.items() if slug not in {"passkey", "fastpass", "staged"}
    ]
    assert all(pw and len(pw) >= 24 for pw in automated)
    assert len(set(automated)) == len(automated)
    for pw in [*automated, MANUAL_PASSWORD]:
        assert pw is not None
        assert not any(pw in line for line in log), "passwords must never be logged"


def test_totp_is_activated_with_a_valid_code_and_the_secret_is_not_logged() -> None:
    org = FakeOrg()
    log: list[str] = []
    seed(org, log=log)

    uid = org.by_login(login_for("totp"))["id"]
    [factor] = org.real_factors(uid)
    assert (factor["factorType"], factor["status"]) == ("token:software:totp", "ACTIVE")
    secret = org.secrets[factor["id"]]
    assert not any(secret in line for line in log)


def test_phone_numbers_are_fictional() -> None:
    org = FakeOrg()
    seed(org)
    phones = [
        f["profile"]["phoneNumber"]
        for factors in org.factors.values()
        for f in factors
        if "phoneNumber" in f["profile"]
    ]
    assert phones
    assert all(p.startswith("+1201555") for p in phones), "555-01xx is reserved for fiction"


def test_reapplying_is_idempotent_and_does_not_prompt() -> None:
    org = FakeOrg()
    seed(org)
    writes_before = len(org.writes)
    prompt = Prompt()

    seed(org, prompt)

    assert len(org.writes) == writes_before
    assert prompt.calls == 0


def test_mismatched_or_weak_manual_password_aborts_before_any_write() -> None:
    org = FakeOrg()
    with pytest.raises(ConfigError, match="at least 12"):
        seed(org, Prompt("short"))
    assert org.writes == []


def test_teardown_removes_only_seed_users_and_groups() -> None:
    org = FakeOrg()
    real = org.add_user("someone.real@example.com")
    seed(org)

    teardown_seed(OktaClient(org.client()), log=lambda _line: None)

    assert list(org.users) == [real]
    assert org.groups == {}
    deletes = [
        r
        for r in org.writes
        if r.method == "DELETE" and re.fullmatch(r"/api/v1/users/[^/]+", r.url.path)
    ]
    assert len(deletes) == len(SEED_USERS)


def test_teardown_double_checks_logins_even_if_search_misbehaves() -> None:
    org = FakeOrg()
    org.add_user("mfa-audit-seed-evil@corp.example")  # prefix match, wrong domain
    teardown_seed(OktaClient(org.client()), log=lambda _line: None)
    assert len(org.users) == 1


@pytest.mark.parametrize(
    "url",
    [
        "https://integrator-1234567.okta.com",
        "https://dev-12345678.okta.com",
    ],
)
def test_dev_orgs_are_allowed(url: str) -> None:
    check_dev_org(url)


@pytest.mark.parametrize(
    "url",
    ["https://acme.okta.com", "https://login.acme.com", "https://integrator-1.okta.com.evil.io"],
)
def test_anything_that_looks_like_production_is_refused(url: str) -> None:
    with pytest.raises(ConfigError, match="dev"):
        check_dev_org(url)


def test_profile_emails_are_plus_addresses_on_the_creators_mailbox() -> None:
    org = FakeOrg()
    seed(org)
    for s in SEED_USERS:
        profile = org.by_login(login_for(s.slug))["profile"]
        assert profile["email"] == f"creator+mfa-audit-seed-{s.slug}@creator.example.net"


def test_auto_enrolled_email_is_reused_not_enrolled_again() -> None:
    org = FakeOrg()  # auto-enrolls email, like the live org
    seed(org)
    email_posts = [
        r for r in org.writes if r.url.path.endswith("/factors") and b'"email"' in r.content
    ]
    assert email_posts == []


def test_email_is_enrolled_on_the_plus_address_when_okta_did_not_auto_enroll() -> None:
    org = FakeOrg(auto_enroll_email=False)
    seed(org)
    uid = org.by_login(login_for("email-only"))["id"]
    assert org.enrolled_email_profile(uid) == {
        "email": "creator+mfa-audit-seed-email-only@creator.example.net"
    }
    assert org.by_login(login_for("no-mfa"))["id"] not in org.email_enrollments


def test_no_mfa_user_has_its_auto_enrolled_email_removed() -> None:
    org = FakeOrg()
    seed(org)
    uid = org.by_login(login_for("no-mfa"))["id"]
    assert uid not in org.email_enrollments
    assert org.by_login(login_for("email-only"))["id"] in org.email_enrollments


@pytest.mark.parametrize("bad", ["", "not-an-email", "a+b@example.net", "@example.net"])
def test_invalid_creator_email_aborts_before_any_write(bad: str) -> None:
    org = FakeOrg()
    with pytest.raises(ConfigError, match="OKTA_SEED_EMAIL"):
        apply_seed(
            OktaClient(org.client()),
            prompt_password=Prompt(),
            log=lambda _line: None,
            creator_email=bad,
        )
    assert org.writes == []


def test_seed_requests_carry_only_seed_logins_and_creator_plus_addresses() -> None:
    org = FakeOrg()
    seed(org)
    for request in org.writes:
        if request.content:
            for address in re.findall(r"[\w.+-]+@[\w.-]+", json.dumps(json.loads(request.content))):
                assert address.endswith("@example.com") or address.startswith(
                    "creator+mfa-audit-seed-"
                ), address


def test_sms_uses_the_identity_engine_phone_enrollment_endpoint() -> None:
    org = FakeOrg()
    seed(org)
    phone_posts = [r for r in org.writes if r.url.path.endswith("/authenticator-enrollments/phone")]
    assert len(phone_posts) == 2  # sms and suspended users
    assert json.loads(phone_posts[0].content)["authenticatorId"] == "autPHONE"


@pytest.mark.parametrize("key", ["phone_number", "google_otp"])
def test_inactive_authenticator_needed_by_the_plan_stops_before_any_write(key: str) -> None:
    org = FakeOrg()
    for authenticator in org.authenticators:
        if authenticator["key"] == key:
            authenticator["status"] = "INACTIVE"
    prompt = Prompt()

    with pytest.raises(ConfigError, match=f"{key}.*Security → Authenticators"):
        seed(org, prompt)

    assert org.writes == []
    assert prompt.calls == 0, "fail before asking for a password"
