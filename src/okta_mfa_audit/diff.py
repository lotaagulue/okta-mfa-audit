"""Compare two runs' summary.json files to track progress over time.

summary.json holds counts only, so the diff never shows user identifiers and
is safe to print in CI logs.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from okta_mfa_audit.config import ConfigError
from okta_mfa_audit.models import PostureTier
from okta_mfa_audit.report import SCHEMA_VERSION


@dataclass(frozen=True)
class SummaryDiff:
    old: Mapping[str, Any]
    new: Mapping[str, Any]

    @property
    def regressed(self) -> bool:
        """More risky users, or fewer phishing-resistant users, than before."""
        old, new = self.old["counts"], self.new["counts"]
        return bool(
            new["risky"] > old["risky"]
            or new["by_tier"][PostureTier.PHISHING_RESISTANT.value]
            < old["by_tier"][PostureTier.PHISHING_RESISTANT.value]
        )

    def lines(self) -> list[str]:
        old, new = self.old["counts"], self.new["counts"]
        out = [
            f"{self.old['generated_at']} -> {self.new['generated_at']}",
            f"in scope: {old['in_scope']} -> {new['in_scope']}"
            f"{_delta(old['in_scope'], new['in_scope'])}",
            f"risky: {old['risky']} ({old['risky_pct']}%) -> {new['risky']} ({new['risky_pct']}%)"
            f"{_delta(old['risky'], new['risky'])}",
        ]
        for tier in PostureTier:
            before, after = old["by_tier"][tier.value], new["by_tier"][tier.value]
            out.append(f"  {tier.value}: {before} -> {after}{_delta(before, after)}")
        out.append(f"result: {_result(self.old)} -> {_result(self.new)}")
        old_v, new_v = list(self.old["violations"]), list(self.new["violations"])
        out += [f"resolved: {v}" for v in old_v if v not in new_v]
        out += [f"new: {v}" for v in new_v if v not in old_v]
        return out


def diff_summaries(old: Mapping[str, Any], new: Mapping[str, Any]) -> SummaryDiff:
    return SummaryDiff(old, new)


def load_summary(path: Path) -> dict[str, Any]:
    """Load summary.json from a run folder or a direct file path."""
    file = path / "summary.json" if path.is_dir() else path
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(f"{file}: not found") from None
    except (ValueError, UnicodeDecodeError):
        raise ConfigError(f"{file}: not valid JSON") from None
    if not isinstance(data, dict):
        raise ConfigError(f"{file}: not a summary.json")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise ConfigError(
            f"{file}: schema_version {data.get('schema_version')} is not supported "
            f"(expected {SCHEMA_VERSION})"
        )
    try:
        counts = data["counts"]
        for key in ("in_scope", "risky", "risky_pct"):
            float(counts[key])
        for tier in PostureTier:
            int(counts["by_tier"][tier.value])
        if not isinstance(data["violations"], list):
            raise TypeError
        str(data["generated_at"])
    except (KeyError, TypeError, ValueError):
        raise ConfigError(f"{file}: missing or malformed fields") from None
    return data


def _delta(before: int, after: int) -> str:
    return f"  ({after - before:+d})" if after != before else ""


def _result(summary: Mapping[str, Any]) -> str:
    return "PASS" if summary.get("passed") else "FAIL"
