"""Write the audit as users.csv, report.md, and summary.json.

Each run gets its own private folder (0700, files 0600): the CSV and
Markdown contain user logins and group memberships. summary.json carries
counts only, so it can be kept long-term to track progress between runs.
"""

from __future__ import annotations

import csv
import io
import json
import os
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from okta_mfa_audit import __version__
from okta_mfa_audit.models import FactorClass, PostureTier, UserPosture
from okta_mfa_audit.summary import LIVE_STATUSES, Summary, in_scope, is_risky

SCHEMA_VERSION = 1

TIER_LABELS = {
    PostureTier.PHISHING_RESISTANT: "Phishing-resistant",
    PostureTier.MFA_NOT_PHISHING_RESISTANT: "MFA, not phishing-resistant",
    PostureTier.PHISHABLE_ONLY: "Phishable only",
    PostureTier.NO_MFA: "No MFA",
}

CSV_COLUMNS = (
    "login",
    "user_id",
    "status",
    "in_scope",
    "tier",
    "risky",
    "groups",
    "phishing_resistant",
    "otp_or_push",
    "phishable",
    "unknown",
    "okta_verify_methods",
    "notes",
)


def write_report(
    out_dir: Path,
    users: Sequence[UserPosture],
    summary: Summary,
    *,
    generated_at: datetime,
    not_for_mfa: Mapping[str, str] | None = None,
) -> Path:
    not_for_mfa = not_for_mfa or {}
    run_dir = out_dir / generated_at.strftime("%Y-%m-%dT%H%M%SZ")
    out_dir.mkdir(parents=True, exist_ok=True)
    run_dir.mkdir(mode=0o700)  # raises FileExistsError rather than overwrite a run
    os.chmod(run_dir, 0o700)  # mkdir's mode is filtered by the umask
    _write_private(run_dir / "users.csv", _csv(users, summary))
    _write_private(run_dir / "report.md", _markdown(users, summary, generated_at, not_for_mfa))
    _write_private(run_dir / "summary.json", _summary_json(summary, generated_at, not_for_mfa))
    return run_dir


def _write_private(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
        f.write(text)


# --------------------------------------------------------------------------- shared


def _active_keys(user: UserPosture, factor_class: FactorClass) -> list[str]:
    return [
        e.key
        for e in user.mfa.enrollments
        if e.status == "ACTIVE" and e.factor_class is factor_class
    ]


def _okta_verify_methods(user: UserPosture) -> list[str]:
    return [m for e in user.mfa.enrollments if e.key == "okta_verify" for m in e.methods]


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- csv

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: str) -> str:
    # Neutralise spreadsheet formula injection (logins/group names are not ours).
    return f"'{value}" if value.startswith(_FORMULA_PREFIXES) else value


def _csv(users: Sequence[UserPosture], summary: Summary) -> str:
    t = summary.thresholds
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for u in users:
        row = {
            "login": u.login,
            "user_id": u.user_id,
            "status": u.status,
            "in_scope": _yes_no(in_scope(u, t)),
            "tier": u.mfa.tier.value,
            "risky": _yes_no(is_risky(u, t)),
            "groups": "; ".join(u.groups),
            "phishing_resistant": "; ".join(_active_keys(u, FactorClass.PHISHING_RESISTANT)),
            "otp_or_push": "; ".join(_active_keys(u, FactorClass.OTP_OR_PUSH)),
            "phishable": "; ".join(_active_keys(u, FactorClass.PHISHABLE)),
            "unknown": "; ".join(_active_keys(u, FactorClass.UNKNOWN)),
            "okta_verify_methods": "; ".join(_okta_verify_methods(u)),
            "notes": "; ".join(u.mfa.notes),
        }
        writer.writerow({k: _cell(v) for k, v in row.items()})
    return buffer.getvalue()


def _yes_no(flag: bool) -> str:
    return "yes" if flag else "no"


# --------------------------------------------------------------------------- json


def _summary_json(summary: Summary, generated_at: datetime, not_for_mfa: Mapping[str, str]) -> str:
    t = summary.thresholds
    data: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool_version": __version__,
        "generated_at": _iso(generated_at),
        "passed": summary.passed,
        "counts": {
            "total_users": summary.total_users,
            "in_scope": summary.in_scope,
            "risky": summary.risky,
            "risky_pct": summary.risky_pct,
            "by_tier": {tier.value: summary.by_tier[tier] for tier in PostureTier},
        },
        "thresholds": {
            "max_risky": t.max_risky,
            "max_risky_pct": t.max_risky_pct,
            "require_phr_groups": list(t.require_phr_groups),
            "include_inactive": t.include_inactive,
        },
        "violations": list(summary.violations),
        "authenticators_not_counted": dict(sorted(not_for_mfa.items())),
    }
    return json.dumps(data, indent=2) + "\n"


# --------------------------------------------------------------------------- markdown

_MD_SPECIAL = str.maketrans({c: f"\\{c}" for c in "\\`*_[]<>|"})


def _md(value: str) -> str:
    """Escape a table cell so data can't break the table or inject links/HTML."""
    return value.translate(_MD_SPECIAL).replace("\n", " ").replace("\r", " ")


def _table(header: Sequence[str], rows: Iterable[Sequence[str]]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return lines


def _markdown(
    users: Sequence[UserPosture],
    summary: Summary,
    generated_at: datetime,
    not_for_mfa: Mapping[str, str],
) -> str:
    t = summary.thresholds
    scope_note = (
        "all users" if t.include_inactive else f"statuses {', '.join(sorted(LIVE_STATUSES))}"
    )
    lines = [
        "# MFA coverage report",
        "",
        f"Generated {_iso(generated_at)} by okta-mfa-audit {__version__}.",
        "",
        f"**Result: {'PASS' if summary.passed else 'FAIL'}**",
        "",
    ]
    lines += [f"- {_md(v)}" for v in summary.violations]
    if summary.violations:
        lines.append("")

    lines += [
        "## Summary",
        "",
        f"In scope: {summary.in_scope} of {summary.total_users} users ({scope_note}).",
        f"Risky (no MFA, or phishable factors only): **{summary.risky}** "
        f"({summary.risky_pct}% of in-scope users).",
        "",
    ]
    lines += _table(
        ("Tier", "Users"), ((TIER_LABELS[tier], str(summary.by_tier[tier])) for tier in PostureTier)
    )

    if not_for_mfa:
        lines += [
            "",
            "Authenticators not counted as MFA (org settings):",
            "",
        ]
        lines += [f"- {_md(key)}: {_md(reason)}" for key, reason in sorted(not_for_mfa.items())]

    risky = [u for u in users if is_risky(u, t)]
    lines += ["", "## Risky users", ""]
    if risky:
        lines += _table(
            ("Login", "Status", "Tier", "Groups", "Active authenticators"),
            (
                (
                    _md(u.login),
                    _md(u.status),
                    TIER_LABELS[u.mfa.tier],
                    _md(", ".join(u.groups)),
                    _md(", ".join(e.key for e in u.mfa.enrollments if e.status == "ACTIVE")),
                )
                for u in risky
            ),
        )
    else:
        lines.append("No risky users.")

    lines += ["", "## All users", ""]
    lines += _table(
        ("Login", "Status", "In scope", "Tier", "Phishing-resistant", "OTP/push", "Phishable"),
        (
            (
                _md(u.login),
                _md(u.status),
                _yes_no(in_scope(u, t)),
                TIER_LABELS[u.mfa.tier],
                _md(", ".join(_active_keys(u, FactorClass.PHISHING_RESISTANT))),
                _md(", ".join(_active_keys(u, FactorClass.OTP_OR_PUSH))),
                _md(", ".join(_active_keys(u, FactorClass.PHISHABLE))),
            )
            for u in users
        ),
    )

    noted = [(u, note) for u in users for note in u.mfa.notes]
    if noted:
        lines += ["", "## Notes", ""]
        lines += _table(("Login", "Note"), ((_md(u.login), _md(n)) for u, n in noted))

    lines += [
        "",
        "## How to read this",
        "",
        "- **Phishing-resistant**: an active FIDO2/WebAuthn (passkey or security key), "
        "smart card, or Okta FastPass enrollment.",
        "- **MFA, not phishing-resistant**: push or one-time-code authenticators. A real "
        "second factor, but a phishing proxy can relay it.",
        "- **Phishable only**: SMS, voice, email, security question, or temporary access code.",
        "- Okta Verify counts as phishing-resistant only when its FastPass method "
        "(`signed_nonce`) is enrolled. Whether sign-ins *require* phishing resistance is "
        "set by authentication policy, which this report does not evaluate.",
        "- Enrollments that are not ACTIVE are listed in Notes and never counted.",
        "- Authenticators the org has made inactive or limited to recovery can't satisfy an "
        "MFA prompt, so enrollments in them count as not MFA (listed under Summary).",
        "",
    ]
    return "\n".join(lines)
