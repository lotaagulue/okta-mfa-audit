"""okta-mfa-audit-seed: create or remove test users in a free dev org.

Separate from the audit CLI on purpose: it uses its own write-capable app
(OKTA_SEED_* settings, keychain account "seeder"), and the audit CLI never
loads write credentials.
"""

from __future__ import annotations

import argparse
import getpass
from collections.abc import Callable, Mapping, Sequence

import httpx

from okta_mfa_audit.auth import OktaAuth, OktaAuthError
from okta_mfa_audit.cli import EXIT_ERROR, EXIT_OK, _default_environ, _fail
from okta_mfa_audit.config import ConfigError, KeychainReader, load_credentials, read_macos_keychain
from okta_mfa_audit.okta_client import OktaAPIError, OktaClient
from okta_mfa_audit.seed import (
    ADMINS_GROUP,
    SEED_GROUP,
    SEED_USERS,
    apply_seed,
    check_creator_email,
    check_dev_org,
    login_for,
    teardown_seed,
)

SEEDER_SCOPES = ("okta.users.manage", "okta.groups.manage", "okta.authenticators.read")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="okta-mfa-audit-seed",
        description="Create (or with --teardown, remove) MFA test users in a free Okta dev org. "
        "Without --apply this is a dry run that makes no API calls.",
    )
    parser.add_argument("--apply", action="store_true", help="actually make the changes")
    parser.add_argument("--teardown", action="store_true", help="remove seed users and groups")
    return parser


def prompt_twice() -> str:
    first = getpass.getpass("Password for the hand-enrolled seed users (not echoed): ")
    if getpass.getpass("Repeat: ") != first:
        raise ConfigError("passwords did not match")
    return first


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    transport: httpx.BaseTransport | None = None,
    keychain: KeychainReader | None = None,
    prompt_password: Callable[[], str] = prompt_twice,
) -> int:
    args = build_parser().parse_args(argv)
    if not args.apply:
        _dry_run(args.teardown)
        return EXIT_OK
    try:
        env = environ if environ is not None else _default_environ()
        creds = load_credentials(env, role="seeder", keychain=keychain or read_macos_keychain)
        check_dev_org(creds.org_url)  # before any network call
        creator_email = env.get("OKTA_SEED_EMAIL", "")
        if not args.teardown:
            check_creator_email(creator_email)
        auth = OktaAuth(
            org_url=creds.org_url,
            client_id=creds.client_id,
            key_id=creds.key_id,
            private_key=creds.private_key,
            scopes=SEEDER_SCOPES,
        )
        with httpx.Client(
            base_url=creds.org_url, auth=auth, transport=transport, timeout=30.0
        ) as client:
            okta = OktaClient(client)
            if args.teardown:
                teardown_seed(okta, log=print)
            else:
                apply_seed(
                    okta, prompt_password=prompt_password, log=print, creator_email=creator_email
                )
                print(f"\nNext: sign in at {creds.org_url} as each 'todo' user above.")
    except (ConfigError, OktaAuthError) as exc:
        _fail(str(exc))
        return EXIT_ERROR
    except OktaAPIError as exc:
        _fail(str(exc))
        for cause in exc.causes:  # seed data is synthetic, so causes are safe to show
            _fail(f"  cause: {cause}")
        if args.apply and not args.teardown:
            _fail("a seed user may be half-created; reset with --teardown --apply, then --apply")
        return EXIT_ERROR
    except httpx.TransportError as exc:
        _fail(f"could not reach Okta: {type(exc).__name__}")
        return EXIT_ERROR
    return EXIT_OK


def _dry_run(teardown: bool) -> None:
    print("Dry run: no API calls made. Re-run with --apply to make these changes.\n")
    if teardown:
        print(f"Would delete every user whose login matches {login_for('*')}")
        print(f"Would delete groups {SEED_GROUP!r} and {ADMINS_GROUP!r}")
        return
    print(f"Would create groups {SEED_GROUP!r} and {ADMINS_GROUP!r}, then these users")
    print("(each email: <OKTA_SEED_EMAIL local part>+mfa-audit-seed-<name>@<its domain>):")
    for s in SEED_USERS:
        extras = [s.status, ", ".join(s.factors) or "no factors"]
        if s.admin:
            extras.append(f"in {ADMINS_GROUP!r}")
        if s.manual_step:
            extras.append(f"then by hand: {s.manual_step}")
        print(f"  {login_for(s.slug)}  ({'; '.join(extras)})")
