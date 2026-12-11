"""Seed a dev org with test users covering every MFA posture tier.

Every seed user's login is ``mfa-audit-seed-<slug>@example.com`` and belongs to
the "MFA Audit Seed" group, so teardown can find exactly what it created.
Free orgs require profile emails on the org creator's email domain, so each
user's *email* is a plus address on the creator's own mailbox
(``you+mfa-audit-seed-<slug>@yourdomain``): any mail Okta sends reaches you,
never a stranger.
Passwords: hand-enrolled users get one password typed once at a hidden prompt;
every other user gets a random password nobody ever sees. None are logged.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit

from okta_mfa_audit.config import ConfigError
from okta_mfa_audit.okta_client import OktaAPIError, OktaClient

LOGIN_PREFIX = "mfa-audit-seed-"
LOGIN_DOMAIN = "@example.com"
SEED_GROUP = "MFA Audit Seed"
ADMINS_GROUP = "MFA Audit Seed Admins"
GROUP_DESCRIPTION = "Created by okta-mfa-audit seed; safe to delete"
# Free developer orgs only. *.oktapreview.com is excluded: those are real
# companies' preview sandboxes.
_DEV_ORG_HOST = re.compile(r"(?:integrator|dev)-\d+\.okta\.com")

Log = Callable[[str], None]


@dataclass(frozen=True)
class SeedUser:
    slug: str
    factors: tuple[str, ...] = ()  # "email" | "sms" | "totp"
    status: str = "ACTIVE"  # ACTIVE | STAGED | SUSPENDED
    admin: bool = False
    manual_step: str | None = None  # hand enrollment still needed after seeding
    # Identity Engine auto-enrolls email for every activated user; remove it to
    # get a genuinely MFA-less user.
    remove_email: bool = False


SEED_USERS: tuple[SeedUser, ...] = (
    SeedUser("no-mfa", remove_email=True),
    SeedUser("email-only", factors=("email",)),
    SeedUser("sms", factors=("sms",), admin=True),
    SeedUser("totp", factors=("totp",)),
    SeedUser("staged", status="STAGED"),
    SeedUser("suspended", factors=("sms",), status="SUSPENDED"),
    SeedUser(
        "passkey",
        admin=True,
        manual_step="enroll Security Key or Biometric (a passkey) in the End-User Dashboard",
    ),
    SeedUser(
        "fastpass",
        admin=True,
        manual_step="enroll Okta Verify on a device with FastPass turned on",
    ),
)


def login_for(slug: str) -> str:
    return f"{LOGIN_PREFIX}{slug}{LOGIN_DOMAIN}"


_EMAIL = re.compile(r"[A-Za-z0-9._-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def email_for(slug: str, creator_email: str) -> str:
    local, domain = creator_email.split("@")
    return f"{local}+{LOGIN_PREFIX}{slug}@{domain}"


def check_creator_email(creator_email: str) -> None:
    if not _EMAIL.fullmatch(creator_email):
        raise ConfigError(
            "OKTA_SEED_EMAIL must be the email you signed up to Okta with (no '+' part): "
            "free orgs only accept user emails on the org creator's email domain"
        )


def check_dev_org(org_url: str) -> None:
    host = urlsplit(org_url).hostname or ""
    if not _DEV_ORG_HOST.fullmatch(host):
        raise ConfigError(
            "seeding is only allowed against free dev orgs (integrator-N.okta.com or "
            f"dev-N.okta.com); refusing {host or org_url!r}"
        )


# --------------------------------------------------------------------------- apply


def apply_seed(
    okta: OktaClient,
    *,
    prompt_password: Callable[[], str],
    log: Log,
    creator_email: str,
    clock: Callable[[], float] = time.time,
) -> None:
    check_creator_email(creator_email)
    missing = [s for s in SEED_USERS if _find_user(okta, login_for(s.slug)) is None]
    for s in SEED_USERS:
        if s not in missing:
            log(f"exists   {login_for(s.slug)} (left unchanged)")
    authenticators = okta.get("/api/v1/authenticators")
    _check_authenticators_active(authenticators, missing)
    authenticator_ids = {str(a.get("key")): str(a.get("id")) for a in authenticators}

    manual_password = ""  # only used when a hand-enrolled user is missing, so it gets set
    if any(s.manual_step for s in missing):
        manual_password = prompt_password()
        _check_manual_password(manual_password)

    groups = {name: _ensure_group(okta, name, log) for name in (SEED_GROUP, ADMINS_GROUP)}
    for s in missing:
        password = manual_password if s.manual_step else _random_password()
        user_id = _create_user(okta, s, password, email_for(s.slug, creator_email))
        okta.put(f"/api/v1/groups/{groups[SEED_GROUP]}/users/{user_id}")
        if s.admin:
            okta.put(f"/api/v1/groups/{groups[ADMINS_GROUP]}/users/{user_id}")
        if s.remove_email:
            _remove_email(okta, user_id)
        for index, factor in enumerate(s.factors):
            _enroll(
                okta,
                user_id,
                s,
                factor,
                index,
                clock,
                email_for(s.slug, creator_email),
                authenticator_ids,
            )
        if s.status == "SUSPENDED":
            okta.post(f"/api/v1/users/{user_id}/lifecycle/suspend")
        detail = ", ".join(s.factors) or "no factors"
        log(f"created  {login_for(s.slug)} ({s.status}; {detail})")

    for s in SEED_USERS:
        if s.manual_step:
            log(f"todo     {login_for(s.slug)}: {s.manual_step}")


# Authenticator each seed factor needs. Email is auto-enrolled by Okta, but it
# still has to exist (it may be recovery-only; that's fine for seeding).
_FACTOR_AUTHENTICATOR = {"sms": "phone_number", "totp": "google_otp", "email": "okta_email"}


def _check_authenticators_active(
    authenticators: list[dict[str, Any]], missing: list[SeedUser]
) -> None:
    status = {str(a.get("key")): a.get("status") for a in authenticators}
    needed = sorted({_FACTOR_AUTHENTICATOR[f] for s in missing for f in s.factors})
    inactive = [key for key in needed if status.get(key) != "ACTIVE"]
    if inactive:
        raise ConfigError(
            f"activate these authenticators first ({', '.join(inactive)}): Admin Console → "
            "Security → Authenticators → Actions → Activate; nothing was changed"
        )


def _find_user(okta: OktaClient, login: str) -> dict[str, Any] | None:
    try:
        user: dict[str, Any] = okta.get(f"/api/v1/users/{quote(login, safe='@')}")
    except OktaAPIError as exc:
        if exc.status == 404:
            return None
        raise
    return user


def _check_manual_password(password: str) -> None:
    if (
        len(password) < 12
        or not re.search(r"[a-z]", password)
        or not re.search(r"[A-Z]", password)
        or not re.search(r"\d", password)
    ):
        raise ConfigError(
            "password must be at least 12 characters with upper case, lower case and a digit"
        )


def _random_password() -> str:
    # 192 bits of randomness; the fixed tail satisfies Okta's complexity rules.
    return f"{secrets.token_urlsafe(24)}Aa1!"


def _ensure_group(okta: OktaClient, name: str, log: Log) -> str:
    found = _find_group(okta, name)
    if found:
        return found
    created = okta.post(
        "/api/v1/groups", json={"profile": {"name": name, "description": GROUP_DESCRIPTION}}
    )
    log(f"created  group {name!r}")
    return str(created["id"])


def _find_group(okta: OktaClient, name: str) -> str | None:
    matches = okta.get("/api/v1/groups", params={"search": f'profile.name eq "{name}"'})
    return str(matches[0]["id"]) if matches else None


def _create_user(okta: OktaClient, s: SeedUser, password: str, email: str) -> str:
    profile = {
        "firstName": "Seed",
        "lastName": s.slug.replace("-", " ").title(),
        "login": login_for(s.slug),
        "email": email,
    }
    if s.status == "STAGED":
        body: dict[str, Any] = {"profile": profile}
        params = {"activate": "false"}
    else:
        body = {"profile": profile, "credentials": {"password": {"value": password}}}
        params = {"activate": "true"}  # with a password set, Okta sends no activation email
    created = okta.post("/api/v1/users", json=body, params=params)
    return str(created["id"])


def _enroll(
    okta: OktaClient,
    user_id: str,
    s: SeedUser,
    factor: str,
    index: int,
    clock: Callable[[], float],
    email: str,
    authenticator_ids: dict[str, str],
) -> None:
    path = f"/api/v1/users/{user_id}/factors"
    if factor == "email":
        if _email_enrollments(okta, user_id):
            return  # Okta already enrolled the primary email
        okta.post(
            path,
            params={"activate": "true"},
            json={
                "factorType": "email",
                "provider": "OKTA",
                "profile": {"email": email},
            },
        )
    elif factor == "sms":
        if "phone_number" not in authenticator_ids:
            raise ConfigError("the Phone authenticator is not enabled in this org")
        # Identity Engine: /factors rejects sms; this endpoint auto-activates and
        # sends nothing. 555-0100..0199 is reserved for fiction.
        phone = f"+1201555{100 + SEED_USERS.index(s) * 2 + index:04d}"
        okta.post(
            f"/api/v1/users/{user_id}/authenticator-enrollments/phone",
            json={
                "authenticatorId": authenticator_ids["phone_number"],
                "profile": {"phoneNumber": phone},
            },
        )
    elif factor == "totp":
        enrolled = okta.post(path, json={"factorType": "token:software:totp", "provider": "GOOGLE"})
        secret = enrolled["_embedded"]["activation"]["sharedSecret"]
        okta.post(
            f"{path}/{enrolled['id']}/lifecycle/activate",
            json={"passCode": totp(secret, at=clock())},
        )
    else:  # pragma: no cover - SEED_USERS is static
        raise ValueError(f"unknown seed factor {factor}")


def _email_enrollments(okta: OktaClient, user_id: str) -> list[str]:
    enrollments = okta.get(f"/api/v1/users/{user_id}/authenticator-enrollments")
    return [str(e["id"]) for e in enrollments if e.get("key") == "okta_email"]


def _remove_email(okta: OktaClient, user_id: str) -> None:
    for enrollment_id in _email_enrollments(okta, user_id):
        okta.delete(f"/api/v1/users/{user_id}/authenticator-enrollments/{enrollment_id}")


# --------------------------------------------------------------------------- teardown


def teardown_seed(okta: OktaClient, *, log: Log) -> None:
    search = {"search": f'profile.login sw "{LOGIN_PREFIX}"'}
    for user in list(okta.get_paged("/api/v1/users", params=search)):
        login = str(user.get("profile", {}).get("login", ""))
        # Never trust the search alone before deleting.
        if not (login.startswith(LOGIN_PREFIX) and login.endswith(LOGIN_DOMAIN)):
            log(f"skipped  {login} (not a seed login)")
            continue
        if user.get("status") != "DEPROVISIONED":
            okta.post(f"/api/v1/users/{user['id']}/lifecycle/deactivate")
        okta.delete(f"/api/v1/users/{user['id']}")
        log(f"deleted  {login}")
    for name in (SEED_GROUP, ADMINS_GROUP):
        group_id = _find_group(okta, name)
        if group_id:
            okta.delete(f"/api/v1/groups/{group_id}")
            log(f"deleted  group {name!r}")


# --------------------------------------------------------------------------- totp


def totp(secret_base32: str, *, at: float, digits: int = 6, step: int = 30) -> str:
    """RFC 6238 TOTP (SHA-1), used to activate Google Authenticator enrollments."""
    secret = secret_base32.upper()
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = struct.pack(">Q", int(at) // step)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**digits).zfill(digits)
