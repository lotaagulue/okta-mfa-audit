"""Committed fixtures must contain nothing identifying.

Deliberately independent of scripts/record_fixtures.py: generic patterns are
checked everywhere (including CI); when the gitignored raw/<name>.sensitive
list exists locally, every value in it is checked too.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
FILES = sorted(FIXTURES.glob("*.json"))

OKTA_HOST = re.compile(r"[a-z0-9-]+\.(?:okta|oktapreview|okta-emea)\.com")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# Phone *formats* (E.164 or NANP with separators). Bare digit runs are not
# matched: epoch timestamps and IDs look like that. Exact recorded values are
# still caught by the .sensitive check below.
PHONE = re.compile(r"\+\d[\d\s().-]{7,}\d|\(\d{3}\)\s?\d{3}-\d{4}|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b")
OKTA_ID = re.compile(r"\b[0-9a-z]{3}[A-Za-z0-9]{17}\b")
# User/group/app IDs can also hide inside other tokens with no word boundary,
# e.g. Okta's users cursor is "2" + user ID (after=200u...).
EMBEDDED_ID = re.compile(r"(?:00u|00g|0oa)[A-Za-z0-9]{17}")


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_fixture_has_no_identifying_data(path: Path) -> None:
    text = path.read_text()
    assert {h for h in OKTA_HOST.findall(text)} <= {"example.okta.com"}
    assert {e for e in EMAIL.findall(text) if not e.endswith("@example.com")} == set()
    assert {p for p in PHONE.findall(text) if "555-01" not in p} == set()
    assert {i for i in OKTA_ID.findall(text) if "FAKE" not in i} == set()
    assert {i for i in EMBEDDED_ID.findall(text) if "FAKE" not in i} == set()


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_fixture_has_none_of_the_locally_recorded_sensitive_values(path: Path) -> None:
    sensitive_file = FIXTURES / "raw" / f"{path.stem}.sensitive"
    if not sensitive_file.exists():
        pytest.skip("raw recording not on this machine (expected in CI)")
    text = path.read_text().lower()
    leaked = [v for v in sensitive_file.read_text().splitlines() if v and v.lower() in text]
    assert leaked == [], f"{len(leaked)} sensitive value(s) survived sanitizing"
