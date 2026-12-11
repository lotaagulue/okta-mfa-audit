"""Record Okta API responses from a dev org and write sanitized test fixtures.

    uv run python scripts/record_fixtures.py <name>

Uses the read-only reader app (same config as the CLI). Writes:
  tests/fixtures/raw/<name>.json         raw responses        (gitignored)
  tests/fixtures/raw/<name>.sensitive    values to never see  (gitignored)
  tests/fixtures/<name>.json             sanitized, committed

Only run this against a dev/test org. Review the sanitized file before committing;
tests/test_fixtures_clean.py fails if anything identifying remains.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import httpx

from okta_mfa_audit.auth import OktaAuth
from okta_mfa_audit.cli import READER_SCOPES, _default_environ
from okta_mfa_audit.config import load_credentials, read_macos_keychain
from okta_mfa_audit.okta_client import OktaClient

FIXTURES = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
FAKE_HOST = "example.okta.com"
KEPT_HEADERS = (
    "link",
    "x-rate-limit-limit",
    "x-rate-limit-remaining",
    "x-rate-limit-reset",
    "date",
)
OKTA_ID = re.compile(r"\b[0-9a-z]{3}[A-Za-z0-9]{17}\b")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE = re.compile(r"\+?\d[\d\s().-]{7,}\d")
# Enrollment/factor profile values that describe the authenticator model or a
# key's structure, not the person or their device. Everything else is redacted.
KEEP_PROFILE_KEYS = frozenset(
    {"authenticatorName", "aaguid", "transports", "platform", "deviceType"}
    | {"kty", "use", "kid", "jwkType", "crv"}
)


# --------------------------------------------------------------------------- record


def record() -> list[dict[str, Any]]:
    env = _default_environ()
    creds = load_credentials(env, role="reader", keychain=read_macos_keychain)
    exchanges: list[dict[str, Any]] = []

    def capture(response: httpx.Response) -> None:
        response.read()
        exchanges.append(
            {
                "method": response.request.method,
                "url": str(response.request.url),
                "status": response.status_code,
                "headers": {
                    k: response.headers.get_list(k) for k in KEPT_HEADERS if k in response.headers
                },
                "body": response.json() if response.content else None,
            }
        )

    auth = OktaAuth(
        org_url=creds.org_url,
        client_id=creds.client_id,
        key_id=creds.key_id,
        private_key=creds.private_key,
        scopes=READER_SCOPES,
    )
    with httpx.Client(
        base_url=creds.org_url, auth=auth, timeout=30.0, event_hooks={"response": [capture]}
    ) as http:
        okta = OktaClient(http)
        okta.get("/api/v1/authenticators")
        # Small page size so the recording exercises real Link-header pagination.
        users = list(okta.get_paged("/api/v1/users", params={"limit": "2"}))
        for user in users:
            uid = user["id"]
            list(okta.get_paged(f"/api/v1/users/{uid}/groups"))
            okta.get(f"/api/v1/users/{uid}/authenticator-enrollments")
            okta.get(f"/api/v1/users/{uid}/factors")
    # Token requests are captured too; never keep them.
    return [e for e in exchanges if "/oauth2/" not in e["url"]]


# --------------------------------------------------------------------------- sanitize

SEED_LOGIN = re.compile(r"mfa-audit-seed-[a-z0-9-]+@example\.com")


def _is_seed_login(value: str) -> bool:
    return bool(SEED_LOGIN.fullmatch(value))


class Sanitizer:
    def __init__(self, org_host: str) -> None:
        self.org_host = org_host
        self.ids: dict[str, str] = {}
        self.emails: dict[str, str] = {}
        self.sensitive: set[str] = {org_host, org_host.split(".")[0]}

    def fake_id(self, real: str) -> str:
        if real not in self.ids:
            n = len(self.ids) + 1
            # Same length and prefix as a real ID; no long digit runs (look like phones).
            self.ids[real] = f"{real[:3]}FAKE{'x' * 9}{n:04d}"
            self.sensitive.add(real)
        return self.ids[real]

    def fake_email(self, real: str) -> str:
        if _is_seed_login(real):
            return real  # synthetic test login: keep it readable
        key = real.lower()
        if key not in self.emails:
            self.emails[key] = f"user{len(self.emails) + 1}@example.com"
            self.sensitive.add(real)
            # Plus addresses share the operator's mailbox name: never let it leak alone.
            local = real.split("@")[0].split("+")[0]
            if len(local) >= 4:
                self.sensitive.add(local)
        return self.emails[key]

    def exchange(self, ex: dict[str, Any]) -> dict[str, Any]:
        body = self.structural(ex["body"])
        clean: dict[str, Any] = self.textual(
            {
                "method": ex["method"],
                "url": ex["url"],
                "status": ex["status"],
                "headers": {k: v for k, v in ex["headers"].items() if k != "date"},
                "body": body,
            }
        )
        return clean

    def structural(self, node: Any, parent_key: str = "") -> Any:
        """Replace fields that can't be found by pattern (names, free-text profile values)."""
        if isinstance(node, list):
            return [self.structural(item, parent_key) for item in node]
        if not isinstance(node, dict):
            return node
        if parent_key == "profile":
            return self.profile(node)
        return {k: self.structural(v, k) for k, v in node.items()}

    def profile(self, profile: dict[str, Any]) -> dict[str, Any]:
        if _is_seed_login(str(profile.get("login", ""))):  # synthetic seed user
            email = str(profile.get("email", ""))
            return {
                "firstName": profile.get("firstName"),
                "lastName": profile.get("lastName"),
                "login": profile["login"],
                "email": self.fake_email(email) if email else None,
            }
        if "login" in profile:  # user profile: rebuild from scratch, keep nothing else
            fake = self.fake_email(str(profile["login"]))
            n = fake.removeprefix("user").split("@")[0]
            for field in (
                "firstName",
                "lastName",
                "displayName",
                "nickName",
                "email",
                "secondEmail",
                "mobilePhone",
                "primaryPhone",
            ):
                if isinstance(profile.get(field), str) and profile[field]:
                    self.sensitive.add(profile[field])
            return {"firstName": "Test", "lastName": f"User{n}", "login": fake, "email": fake}
        if set(profile) <= {"name", "description"}:
            return dict(profile)  # group profile: names are test data
        redacted: dict[str, Any] = self.redact(profile)  # enrollment / factor profile
        return redacted

    def redact(self, node: Any, key: str = "") -> Any:
        if isinstance(node, dict):
            return {k: self.redact(v, k) for k, v in node.items()}
        if isinstance(node, list):
            return [self.redact(item, key) for item in node]
        if isinstance(node, str) and node and key not in KEEP_PROFILE_KEYS:
            if not _is_seed_login(node):  # e.g. TOTP credentialId = synthetic login
                self.sensitive.add(node)
            return "+1 555-0100" if PHONE.fullmatch(node) else f"<redacted {key}>"
        return node

    def textual(self, node: Any) -> Any:
        text = json.dumps(node)
        text = text.replace(self.org_host, FAKE_HOST)
        text = EMAIL.sub(
            lambda m: (
                m.group(0) if m.group(0).endswith("@example.com") else self.fake_email(m.group(0))
            ),
            text,
        )
        text = OKTA_ID.sub(
            lambda m: m.group(0) if "FAKE" in m.group(0) else self.fake_id(m.group(0)), text
        )
        # IDs can also be embedded without a word boundary (the users cursor is
        # "2" + user ID), so replace every known ID wherever it appears.
        for real, fake in self.ids.items():
            text = text.replace(real, fake)
        return json.loads(text)


def main() -> None:
    args = sys.argv[1:]
    from_raw = "--from-raw" in args
    names = [a for a in args if a != "--from-raw"]
    if len(names) != 1 or not re.fullmatch(r"[a-z0-9_]+", names[0]):
        sys.exit(
            "usage: record_fixtures.py <name> [--from-raw]   (re-sanitize without calling Okta)"
        )
    name = names[0]
    raw_dir = FIXTURES / "raw"
    raw_file = raw_dir / f"{name}.json"
    if from_raw:
        exchanges = json.loads(raw_file.read_text())
    else:
        exchanges = record()
        raw_dir.mkdir(parents=True, exist_ok=True)
        raw_file.write_text(json.dumps(exchanges, indent=2))
    org_host = httpx.URL(exchanges[0]["url"]).host

    sanitizer = Sanitizer(org_host)
    clean = [sanitizer.exchange(ex) for ex in exchanges]
    (FIXTURES / f"{name}.json").write_text(json.dumps(clean, indent=2) + "\n")
    sensitive = sorted(v for v in sanitizer.sensitive if len(v) >= 4)
    (raw_dir / f"{name}.sensitive").write_text("\n".join(sensitive) + "\n")
    print(f"sanitized {len(exchanges)} responses -> tests/fixtures/{name}.json")


if __name__ == "__main__":
    main()
