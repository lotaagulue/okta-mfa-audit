from __future__ import annotations

import httpx

from okta_mfa_audit.models import PostureTier
from okta_mfa_audit.okta_client import OktaClient
from okta_mfa_audit.posture import collect_postures, fetch_not_for_mfa
from tests.fixtures_io import replay_transport


def test_collects_recorded_user_with_groups_and_posture() -> None:
    http = httpx.Client(
        base_url="https://example.okta.com", transport=replay_transport("admin_only")
    )

    # The fixture was recorded with limit=2 to exercise real Link headers.
    [user] = collect_postures(OktaClient(http), page_size=2)

    assert user.user_id == "00uFAKExxxxxxxxx0001"
    assert user.login == "user1@example.com"
    assert user.status == "ACTIVE"
    assert user.groups == ("Everyone",)
    assert user.mfa.tier is PostureTier.PHISHING_RESISTANT


def test_authenticators_unusable_for_sign_in_are_identified() -> None:
    authenticators = [
        {"key": "okta_password", "status": "ACTIVE", "settings": {}},
        {"key": "okta_email", "status": "ACTIVE", "settings": {"allowedFor": "recovery"}},
        {"key": "phone_number", "status": "ACTIVE", "settings": {"allowedFor": "any"}},
        {"key": "security_question", "status": "ACTIVE", "settings": {"allowedFor": "none"}},
        {"key": "google_otp", "status": "INACTIVE"},
        {"key": "webauthn", "status": "ACTIVE"},
        {"key": "okta_verify", "status": "ACTIVE", "settings": {"allowedFor": "sso"}},
    ]
    http = httpx.Client(
        base_url="https://example.okta.com",
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json=authenticators)),
    )

    assert fetch_not_for_mfa(OktaClient(http)) == {
        "okta_email": "allowed for recovery only",
        "security_question": "not allowed for authentication",
        "google_otp": "authenticator inactive",
    }
