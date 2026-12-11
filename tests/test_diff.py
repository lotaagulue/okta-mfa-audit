from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from okta_mfa_audit.cli import main
from okta_mfa_audit.diff import diff_summaries


def summary(
    when: str,
    *,
    in_scope: int,
    risky: int,
    tiers: tuple[int, int, int, int],
    violations: list[str],
    schema: int = 1,
) -> dict[str, Any]:
    phr, mfa, phishable, none = tiers
    return {
        "schema_version": schema,
        "generated_at": when,
        "passed": not violations,
        "counts": {
            "total_users": in_scope + 2,
            "in_scope": in_scope,
            "risky": risky,
            "risky_pct": round(100 * risky / in_scope, 1),
            "by_tier": {
                "phishing_resistant": phr,
                "mfa_not_phishing_resistant": mfa,
                "phishable_only": phishable,
                "no_mfa": none,
            },
        },
        "violations": violations,
    }


BEFORE = summary(
    "2026-12-11T07:51:06Z",
    in_scope=6,
    risky=2,
    tiers=(3, 1, 0, 2),
    violations=["2 risky users exceed --max-risky 0", "group 'Admins': 1 of 3 ..."],
)
AFTER = summary(
    "2026-12-18T07:51:06Z",
    in_scope=6,
    risky=1,
    tiers=(4, 1, 0, 1),
    violations=["1 risky users exceed --max-risky 0"],
)


def test_diff_reports_movement_per_tier_and_risk() -> None:
    d = diff_summaries(BEFORE, AFTER)

    assert d.lines() == [
        "2026-12-11T07:51:06Z -> 2026-12-18T07:51:06Z",
        "in scope: 6 -> 6",
        "risky: 2 (33.3%) -> 1 (16.7%)  (-1)",
        "  phishing_resistant: 3 -> 4  (+1)",
        "  mfa_not_phishing_resistant: 1 -> 1",
        "  phishable_only: 0 -> 0",
        "  no_mfa: 2 -> 1  (-1)",
        "result: FAIL -> FAIL",
        "resolved: 2 risky users exceed --max-risky 0",
        "resolved: group 'Admins': 1 of 3 ...",
        "new: 1 risky users exceed --max-risky 0",
    ]
    assert d.regressed is False


def test_more_risky_or_fewer_phishing_resistant_users_is_a_regression() -> None:
    assert diff_summaries(AFTER, BEFORE).regressed is True
    fewer_phr = summary("t", in_scope=6, risky=1, tiers=(3, 2, 0, 1), violations=[])
    assert diff_summaries(AFTER, fewer_phr).regressed is True


def write(dir_: Path, data: dict[str, Any]) -> Path:
    dir_.mkdir()
    (dir_ / "summary.json").write_text(json.dumps(data))
    return dir_


def test_cli_accepts_run_folders_or_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = write(tmp_path / "old", BEFORE)
    new = write(tmp_path / "new", AFTER)

    assert main(["diff", str(old), str(new / "summary.json")]) == 0
    assert "risky: 2 (33.3%) -> 1 (16.7%)  (-1)" in capsys.readouterr().out


def test_cli_fail_on_regression(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    old = write(tmp_path / "old", AFTER)
    new = write(tmp_path / "new", BEFORE)
    assert main(["diff", str(old), str(new)]) == 0
    assert main(["diff", "--fail-on-regression", str(old), str(new)]) == 1
    assert "REGRESSION" in capsys.readouterr().out


def test_cli_rejects_unknown_schema_and_unreadable_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    good = write(tmp_path / "good", BEFORE)
    future = write(tmp_path / "future", {**BEFORE, "schema_version": 2})
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "summary.json").write_text("{not json")

    assert main(["diff", str(good), str(future)]) == 2
    assert "schema_version 2" in capsys.readouterr().err
    assert main(["diff", str(good), str(tmp_path / "missing")]) == 2
    assert main(["diff", str(good), str(tmp_path / "broken")]) == 2
