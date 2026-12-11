from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from okta_mfa_audit.cli import main
from tests.fake_okta import ORG_URL, FakeOkta


@pytest.fixture
def env(client_key: rsa.RSAPrivateKey) -> dict[str, str]:
    der = client_key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return {
        "OKTA_ORG_URL": ORG_URL,
        "OKTA_CLIENT_ID": "0oaREADER",
        "OKTA_KEY_ID": "kid-r",
        "OKTA_PRIVATE_KEY": base64.b64encode(der).decode(),
    }


@pytest.fixture
def org(okta: FakeOkta) -> FakeOkta:
    okta.add_user(
        "00uADMIN",
        "admin@example.com",
        groups=("Everyone", "Admins"),
        enrollments=("okta_password", "webauthn", "okta_email"),
    )
    okta.add_user(
        "00uFAST",
        "fastpass@example.com",
        groups=("Everyone", "Admins"),
        enrollments=("okta_password", "okta_verify"),
        factors=("signed_nonce", "push"),
    )
    okta.add_user("00uSMS", "sms@example.com", enrollments=("okta_password", "phone_number"))
    okta.add_user("00uNONE", "nomfa@example.com", enrollments=("okta_password",))
    okta.add_user("00uSTAGED", "staged@example.com", status="STAGED", enrollments=())
    return okta


def run(
    org: FakeOkta, env: dict[str, str], capsys: pytest.CaptureFixture[str], *args: str
) -> tuple[int, str, str]:
    code = main(
        ["report", *args], environ=env, transport=org.transport(), keychain=lambda s, a: None
    )
    out, err = capsys.readouterr()
    return code, out, err


def only_run_dir(out: Path) -> Path:
    [run_dir] = list(out.iterdir())
    return run_dir


def test_report_without_thresholds_passes_and_writes_files(
    org: FakeOkta, env: dict[str, str], capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    code, out, _ = run(org, env, capsys, "--out", str(tmp_path))

    assert code == 0
    summary = json.loads((only_run_dir(tmp_path) / "summary.json").read_text())
    assert summary["counts"]["by_tier"] == {
        "phishing_resistant": 2,
        "mfa_not_phishing_resistant": 0,
        "phishable_only": 1,
        "no_mfa": 1,
    }
    assert summary["counts"]["in_scope"] == 4
    assert "risky: 2 of 4 in-scope users (50.0%)" in out
    assert "PASS" in out


def test_threshold_breach_exits_1_and_names_violations(
    org: FakeOkta, env: dict[str, str], capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    code, out, _ = run(
        org,
        env,
        capsys,
        "--out",
        str(tmp_path),
        "--max-risky",
        "1",
        "--require-phr-group",
        "Admins",
    )
    assert code == 1
    assert "FAIL" in out
    assert "2 risky users exceed --max-risky 1" in out


def test_required_admin_group_passes_when_all_admins_are_phishing_resistant(
    org: FakeOkta, env: dict[str, str], capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    code, _, _ = run(org, env, capsys, "--out", str(tmp_path), "--require-phr-group", "Admins")
    assert code == 0


def test_stdout_never_contains_user_identifiers(
    org: FakeOkta, env: dict[str, str], capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _, out, err = run(org, env, capsys, "--out", str(tmp_path), "--max-risky", "0")
    for leaked in ("@example.com", "00uSMS", "00uNONE"):
        assert leaked not in out + err


def test_include_inactive_counts_staged_users(
    org: FakeOkta, env: dict[str, str], capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _, out, _ = run(org, env, capsys, "--out", str(tmp_path), "--include-inactive")
    assert "risky: 3 of 5 in-scope users (60.0%)" in out


def test_api_error_exits_2(
    org: FakeOkta, env: dict[str, str], capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    org.api_error = (403, {"errorCode": "E0000006", "errorSummary": "Forbidden"})
    code, _, err = run(org, env, capsys, "--out", str(tmp_path))
    assert code == 2
    assert "E0000006" in err
    assert list(tmp_path.iterdir()) == [], "no partial report on failure"


@pytest.mark.parametrize("bad", [["--max-risky", "-1"], ["--max-risky-pct", "101"]])
def test_invalid_thresholds_are_rejected(
    org: FakeOkta, env: dict[str, str], tmp_path: Path, bad: list[str]
) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["report", "--out", str(tmp_path), *bad], environ=env, transport=org.transport())
    assert exc.value.code == 2


def test_recovery_only_email_is_not_counted_as_mfa(
    okta: FakeOkta, env: dict[str, str], capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    okta.authenticators = [
        {"key": "okta_email", "status": "ACTIVE", "settings": {"allowedFor": "recovery"}}
    ]
    okta.add_user("00uE", "email@example.com", enrollments=("okta_password", "okta_email"))

    code, _, _ = run(okta, env, capsys, "--out", str(tmp_path))

    run_dir = only_run_dir(tmp_path)
    summary = json.loads((run_dir / "summary.json").read_text())
    assert code == 0
    assert summary["counts"]["by_tier"]["no_mfa"] == 1
    assert summary["authenticators_not_counted"] == {"okta_email": "allowed for recovery only"}
    md = (run_dir / "report.md").read_text()
    assert "okta\\_email: allowed for recovery only" in md
