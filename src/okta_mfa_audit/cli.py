"""Command-line entry point."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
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
from okta_mfa_audit.diff import diff_summaries, load_summary
from okta_mfa_audit.keygen import KeychainWriter, run_keygen, write_macos_keychain
from okta_mfa_audit.okta_client import OktaAPIError, OktaClient
from okta_mfa_audit.posture import collect_postures, fetch_not_for_mfa
from okta_mfa_audit.report import write_report
from okta_mfa_audit.summary import Thresholds, summarize

READER_SCOPES = ("okta.users.read", "okta.authenticators.read")

EXIT_OK = 0
EXIT_THRESHOLD = 1
EXIT_ERROR = 2


def _non_negative_int(text: str) -> int:
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return value


def _percentage(text: str) -> float:
    value = float(text)
    if not 0.0 <= value <= 100.0:
        raise argparse.ArgumentTypeError("must be between 0 and 100")
    return value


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
    report = commands.add_parser(
        "report",
        help="audit every user's MFA posture; exit 1 if a threshold is breached",
        description="Writes users.csv, report.md and summary.json to a new folder under --out. "
        "Exit codes: 0 pass, 1 threshold breached, 2 error.",
    )
    report.add_argument("--out", type=Path, default=Path("reports"), help="default: reports/")
    report.add_argument(
        "--max-risky",
        type=_non_negative_int,
        metavar="N",
        help="fail if more than N in-scope users have no MFA or only phishable factors",
    )
    report.add_argument(
        "--max-risky-pct",
        type=_percentage,
        metavar="PCT",
        help="fail if more than PCT%% of in-scope users are risky",
    )
    report.add_argument(
        "--require-phr-group",
        action="append",
        default=[],
        metavar="GROUP",
        help="fail unless every in-scope member of GROUP is phishing-resistant (repeatable)",
    )
    report.add_argument(
        "--include-inactive",
        action="store_true",
        help="also count STAGED, PROVISIONED and SUSPENDED users",
    )
    keygen = commands.add_parser(
        "keygen",
        help="create an app key pair: private key to the macOS keychain, public JWK printed",
    )
    keygen.add_argument("role", choices=("reader", "seeder"))
    diff = commands.add_parser(
        "diff",
        help="compare two runs (folders or summary.json files); counts only",
        description="Exit codes: 0 ok, 1 regression with --fail-on-regression, 2 error.",
    )
    diff.add_argument("old", type=Path)
    diff.add_argument("new", type=Path)
    diff.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="exit 1 if risky users went up or phishing-resistant users went down",
    )
    return parser


def run_diff(args: argparse.Namespace) -> int:
    result = diff_summaries(load_summary(args.old), load_summary(args.new))
    for line in result.lines():
        print(line)
    if result.regressed:
        print("REGRESSION: more risky users or fewer phishing-resistant users than before")
        if args.fail_on_regression:
            return EXIT_THRESHOLD
    return EXIT_OK


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    transport: httpx.BaseTransport | None = None,
    keychain: KeychainReader | None = None,
    keychain_writer: KeychainWriter | None = None,
) -> int:
    args = build_parser().parse_args(argv)
    keychain = keychain or read_macos_keychain
    try:
        if args.command == "diff":  # offline: needs no credentials or .env
            return run_diff(args)
        if args.command == "keygen":
            run_keygen(args.role, keychain_writer or write_macos_keychain)
            return EXIT_OK
        env = environ if environ is not None else _default_environ()
        if args.command == "check-auth":
            return check_auth(env, transport, keychain)
        if args.command == "report":
            return run_report(args, env, transport, keychain)
    except (ConfigError, OktaAuthError, OktaAPIError) as exc:
        _fail(str(exc))
        return EXIT_ERROR
    except httpx.TransportError as exc:
        _fail(f"could not reach Okta: {type(exc).__name__}")
        return EXIT_ERROR
    raise AssertionError(f"unhandled command {args.command}")  # pragma: no cover


def _reader_session(
    env: Mapping[str, str], transport: httpx.BaseTransport | None, keychain: KeychainReader
) -> tuple[httpx.Client, OktaAuth]:
    creds = load_credentials(env, role="reader", keychain=keychain)
    auth = OktaAuth(
        org_url=creds.org_url,
        client_id=creds.client_id,
        key_id=creds.key_id,
        private_key=creds.private_key,
        scopes=READER_SCOPES,
    )
    client = httpx.Client(base_url=creds.org_url, auth=auth, transport=transport, timeout=30.0)
    return client, auth


def run_report(
    args: argparse.Namespace,
    env: Mapping[str, str],
    transport: httpx.BaseTransport | None,
    keychain: KeychainReader,
) -> int:
    thresholds = Thresholds(
        max_risky=args.max_risky,
        max_risky_pct=args.max_risky_pct,
        require_phr_groups=tuple(args.require_phr_group),
        include_inactive=args.include_inactive,
    )
    client, _ = _reader_session(env, transport, keychain)
    with client:
        okta = OktaClient(client)
        not_for_mfa = fetch_not_for_mfa(okta)
        users = collect_postures(okta, not_for_mfa=frozenset(not_for_mfa))
    summary = summarize(users, thresholds)
    run_dir = write_report(
        args.out, users, summary, generated_at=datetime.now(UTC), not_for_mfa=not_for_mfa
    )

    # Counts and violations only: CI logs may be public. Per-user detail is in run_dir.
    print(f"users: {summary.total_users} total, {summary.in_scope} in scope")
    for tier, count in summary.by_tier.items():
        print(f"  {tier.value}: {count}")
    print(f"risky: {summary.risky} of {summary.in_scope} in-scope users ({summary.risky_pct}%)")
    print(f"report: {run_dir}")
    if summary.passed:
        print("PASS")
        return EXIT_OK
    print("FAIL")
    for violation in summary.violations:
        print(f"  - {violation}")
    return EXIT_THRESHOLD


def check_auth(
    env: Mapping[str, str], transport: httpx.BaseTransport | None, keychain: KeychainReader
) -> int:
    client, auth = _reader_session(env, transport, keychain)
    with client:
        # limit=1 proves access with minimal data; bodies are never printed.
        responses = [
            ("/api/v1/users", client.get("/api/v1/users", params={"limit": "1"})),
            ("/api/v1/authenticators", client.get("/api/v1/authenticators")),
        ]

    host = client.base_url.host
    print(f"✓ token issued by {host} (type: {auth.token_type})")
    print(f"✓ granted scopes: {' '.join(auth.granted_scopes) or '(none reported)'}")
    failed = False
    for path, response in responses:
        if response.status_code == 200:
            print(f"✓ GET {path}: 200")
            continue
        failed = True
        _fail(f"GET {path} returned {response.status_code}{_okta_error(response)}")
        if response.status_code == 403:
            _fail(
                f"the app needs the {' and '.join(READER_SCOPES)} scopes granted "
                "(Okta API Scopes tab) and an admin role assigned (Admin roles tab, "
                "e.g. Read-only Administrator)"
            )
    return EXIT_ERROR if failed else EXIT_OK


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
