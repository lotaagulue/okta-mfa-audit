"""Assemble each user's MFA posture from the Okta API.

One org-wide read of authenticator settings (okta.authenticators.read), then
three reads per user (groups, authenticator enrollments, factors; okta.users.read).
"""

from __future__ import annotations

import re
from typing import Any

from okta_mfa_audit.classify import classify_user
from okta_mfa_audit.models import UserPosture
from okta_mfa_audit.okta_client import OktaAPIError, OktaClient

_OKTA_ID = re.compile(r"[A-Za-z0-9]{1,64}")


def fetch_not_for_mfa(okta: OktaClient) -> dict[str, str]:
    """Authenticator keys the org doesn't allow for sign-in, with the reason.

    Needs okta.authenticators.read. An enrolled authenticator that is inactive or
    limited to recovery can't satisfy an MFA prompt, so it must not count.
    """
    reasons = {"recovery": "allowed for recovery only", "none": "not allowed for authentication"}
    found: dict[str, str] = {}
    for authenticator in okta.get("/api/v1/authenticators"):
        key = str(authenticator.get("key", ""))
        allowed_for = (authenticator.get("settings") or {}).get("allowedFor")
        if authenticator.get("status") != "ACTIVE":
            found[key] = "authenticator inactive"
        elif allowed_for in reasons:
            found[key] = reasons[allowed_for]
    return found


def collect_postures(
    okta: OktaClient, *, page_size: int = 200, not_for_mfa: frozenset[str] = frozenset()
) -> list[UserPosture]:
    postures = []
    for user in okta.get_paged("/api/v1/users", params={"limit": str(page_size)}):
        user_id = _checked_id(user.get("id"))
        groups = tuple(
            str(g.get("profile", {}).get("name", g.get("id", "")))
            for g in okta.get_paged(f"/api/v1/users/{user_id}/groups")
        )
        enrollments: list[dict[str, Any]] = okta.get(
            f"/api/v1/users/{user_id}/authenticator-enrollments"
        )
        factors: list[dict[str, Any]] = okta.get(f"/api/v1/users/{user_id}/factors")
        postures.append(
            UserPosture(
                user_id=user_id,
                login=str(user.get("profile", {}).get("login", "")),
                status=str(user.get("status", "")),
                groups=groups,
                mfa=classify_user(enrollments, factors, not_for_mfa=not_for_mfa),
            )
        )
    return postures


def _checked_id(value: object) -> str:
    # IDs are interpolated into URL paths; refuse anything that isn't an Okta ID.
    if not isinstance(value, str) or not _OKTA_ID.fullmatch(value):
        raise OktaAPIError("unexpected user id in /api/v1/users response")
    return value
