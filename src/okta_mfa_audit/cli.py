"""Command-line entry point."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

import httpx

from okta_mfa_audit import __version__
from okta_mfa_audit.auth import OktaAuth, OktaAuthError
from okta_mfa_audit.config import (
    ConfigError,
    KeychainReader,
    load_credentials,
    merge_env,
    parse_dotenv,
    read_macos_keychain,
)

READER_SCOPES = ("okta.users.read",)

EXIT_OK = 0
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="okta-mfa-audit",
        description="Audit MFA coverage and phishing-resistant authenticator adoption in Okta.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser(
        "check-auth",
        help="get a token for the read-only app and make one API call; prints no user data",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    transport: httpx.BaseTransport | None = None,
    keychain: KeychainReader | None = None,
) -> int:
    args = build_parser().parse_args(argv)
    keychain = keychain or read_macos_keychain
    try:
        env = environ if environ is not None else _default_environ()
        if args.command == "check-auth":
            return check_auth(env, transport, keychain)
    except (ConfigError, OktaAuthError) as exc:
        _fail(str(exc))
        return EXIT_ERROR
    except httpx.TransportError as exc:
        _fail(f"could not reach Okta: {type(exc).__name__}")
        return EXIT_ERROR
    raise AssertionError(f"unhandled command {args.command}")  # pragma: no cover


def check_auth(
    env: Mapping[str, str], transport: httpx.BaseTransport | None, keychain: KeychainReader
) -> int:
    creds = load_credentials(env, role="reader", keychain=keychain)
    auth = OktaAuth(
        org_url=creds.org_url,
        client_id=creds.client_id,
        key_id=creds.key_id,
        private_key=creds.private_key,
        scopes=READER_SCOPES,
    )
    with httpx.Client(
        base_url=creds.org_url, auth=auth, transport=transport, timeout=30.0
    ) as client:
        # limit=1 proves access with minimal data; the body is never printed.
        response = client.get("/api/v1/users", params={"limit": "1"})

    host = httpx.URL(creds.org_url).host
    print(f"✓ token issued by {host} (type: {auth.token_type})")
    print(f"✓ granted scopes: {' '.join(auth.granted_scopes) or '(none reported)'}")
    if response.status_code == 200:
        print("✓ GET /api/v1/users: 200")
        return EXIT_OK

    _fail(f"GET /api/v1/users returned {response.status_code}{_okta_error(response)}")
    if response.status_code == 403:
        _fail(
            "the app needs the okta.users.read scope granted (Okta API Scopes tab) "
            "and an admin role assigned (Admin roles tab, e.g. Read-only Administrator)"
        )
    return EXIT_ERROR


def _okta_error(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return ""
    if not isinstance(body, dict):
        return ""
    code, summary = body.get("errorCode"), body.get("errorSummary")
    return f" {code}: {summary}" if code else ""


def _fail(message: str) -> None:
    print(f"✗ {message}", file=sys.stderr)


def _default_environ() -> dict[str, str]:
    dotenv_path = Path(".env")
    dotenv = parse_dotenv(dotenv_path.read_text()) if dotenv_path.is_file() else {}
    return merge_env(process=os.environ, dotenv=dotenv)
