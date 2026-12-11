from __future__ import annotations

import csv
import json
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest

from okta_mfa_audit.models import FactorClass as F
from okta_mfa_audit.models import PostureTier as T
from okta_mfa_audit.report import write_report
from okta_mfa_audit.summary import Thresholds, summarize
from tests.builders import enrolled, user

WHEN = datetime(2026, 12, 11, 7, 15, 0, tzinfo=UTC)

USERS = [
    user(
        "admin@example.com",
        T.PHISHING_RESISTANT,
        groups=("Everyone", "Admins"),
        enrollments=(
            enrolled("okta_password", F.NOT_MFA),
            enrolled("webauthn", F.PHISHING_RESISTANT),
            enrolled("okta_verify", F.PHISHING_RESISTANT, methods=("signed_nonce", "totp")),
            enrolled("okta_email", F.PHISHABLE),
        ),
    ),
    user(
        "sms@example.com",
        T.PHISHABLE_ONLY,
        groups=("Everyone", "Sales|EMEA"),
        enrollments=(
            enrolled("phone_number", F.PHISHABLE),
            enrolled("webauthn", F.PHISHING_RESISTANT, status="PENDING_ACTIVATION"),
        ),
        notes=("webauthn not counted: status PENDING_ACTIVATION",),
    ),
    user('=HYPERLINK("http://x")@example.com', T.NO_MFA),
    user("staged@example.com", T.NO_MFA, status="STAGED"),
]


@pytest.fixture
def report(tmp_path: Path) -> Path:
    summary = summarize(USERS, Thresholds(max_risky=0, require_phr_groups=("Admins",)))
    return write_report(tmp_path, USERS, summary, generated_at=WHEN)


def test_writes_a_private_timestamped_folder(report: Path, tmp_path: Path) -> None:
    assert report == tmp_path / "2026-12-11T071500Z"
    assert sorted(p.name for p in report.iterdir()) == ["report.md", "summary.json", "users.csv"]
    assert stat.S_IMODE(report.stat().st_mode) == 0o700
    for f in report.iterdir():
        assert stat.S_IMODE(f.stat().st_mode) == 0o600, f.name


def test_never_overwrites_an_existing_run(tmp_path: Path) -> None:
    summary = summarize(USERS, Thresholds())
    write_report(tmp_path, USERS, summary, generated_at=WHEN)
    with pytest.raises(FileExistsError):
        write_report(tmp_path, USERS, summary, generated_at=WHEN)


def rows(report: Path) -> list[dict[str, str]]:
    with (report / "users.csv").open(newline="") as f:
        return list(csv.DictReader(f))


def test_csv_has_one_row_per_user_with_classified_enrollments(report: Path) -> None:
    by_login = {r["login"]: r for r in rows(report)}
    assert len(by_login) == 4

    admin = by_login["admin@example.com"]
    assert admin["tier"] == "phishing_resistant"
    assert admin["risky"] == "no"
    assert admin["groups"] == "Everyone; Admins"
    assert admin["phishing_resistant"] == "webauthn; okta_verify"
    assert admin["phishable"] == "okta_email"
    assert admin["okta_verify_methods"] == "signed_nonce; totp"

    sms = by_login["sms@example.com"]
    assert (sms["tier"], sms["risky"]) == ("phishable_only", "yes")
    assert sms["phishing_resistant"] == "", "pending enrollments are not listed as held"
    assert sms["notes"] == "webauthn not counted: status PENDING_ACTIVATION"

    staged = by_login["staged@example.com"]
    assert (staged["in_scope"], staged["risky"]) == ("no", "no")


def test_csv_neutralises_spreadsheet_formulas(report: Path) -> None:
    logins = [r["login"] for r in rows(report)]
    assert '\'=HYPERLINK("http://x")@example.com' in logins
    assert not any(login.startswith("=") for login in logins)


def test_summary_json_has_counts_but_no_user_identifiers(report: Path) -> None:
    data = json.loads((report / "summary.json").read_text())

    assert data["schema_version"] == 1
    assert data["generated_at"] == "2026-12-11T07:15:00Z"
    assert data["passed"] is False
    assert data["counts"] == {
        "total_users": 4,
        "in_scope": 3,
        "risky": 2,
        "risky_pct": 66.7,
        "by_tier": {
            "phishing_resistant": 1,
            "mfa_not_phishing_resistant": 0,
            "phishable_only": 1,
            "no_mfa": 1,
        },
    }
    assert data["thresholds"]["max_risky"] == 0
    assert data["thresholds"]["require_phr_groups"] == ["Admins"]
    assert data["violations"] == ["2 risky users exceed --max-risky 0"]
    text = (report / "summary.json").read_text()
    assert "@example.com" not in text
    assert "00u" not in text


def test_markdown_states_result_counts_and_risky_users(report: Path) -> None:
    md = (report / "report.md").read_text()

    assert "**Result: FAIL**" in md
    assert "- 2 risky users exceed --max-risky 0" in md
    assert "| Phishing-resistant | 1 |" in md
    assert "| No MFA | 1 |" in md
    risky_section = md.split("## Risky users", 1)[1].split("\n## ", 1)[0]
    assert "sms@example.com" in risky_section
    assert "admin@example.com" not in risky_section
    assert "staged@example.com" not in risky_section
    assert "Sales\\|EMEA" in md, "pipes in cells must be escaped"
    # Escaped so underscores can't start emphasis; renders as PENDING_ACTIVATION.
    assert "webauthn not counted: status PENDING\\_ACTIVATION" in md


def test_markdown_for_a_clean_org(tmp_path: Path) -> None:
    clean = [USERS[0]]
    md_dir = write_report(tmp_path, clean, summarize(clean, Thresholds()), generated_at=WHEN)
    md = (md_dir / "report.md").read_text()
    assert "**Result: PASS**" in md
    assert "No risky users." in md
