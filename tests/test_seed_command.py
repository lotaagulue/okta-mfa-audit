from __future__ import annotations

import base64
from urllib.parse import parse_qs

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from okta_mfa_audit.seed import SEED_USERS, login_for
from okta_mfa_audit.seed_cli import main
from tests.fake_okta import FakeOkta
from tests.fake_org import BASE, FakeOrg

PASSWORD = "Correct-Horse-Battery-9"


@pytest.fixture
def env(client_key: rsa.RSAPrivateKey) -> dict[str, str]:
    der = client_key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return {
        "OKTA_ORG_URL": BASE,
        "OKTA_SEED_CLIENT_ID": "0oaSEEDER",
        "OKTA_SEED_KEY_ID": "kid-s",
        "OKTA_SEED_PRIVATE_KEY": base64.b64encode(der).decode(),
        "OKTA_SEED_EMAIL": "creator@creator.example.net",
        # Reader settings must not be used by the seeder.
        "OKTA_CLIENT_ID": "0oaREADER",
    }


@pytest.fixture
def issuer(client_key: rsa.RSAPrivateKey) -> FakeOkta:
    return FakeOkta(org_url=BASE, client_public_key=client_key.public_key())


def run(
    args: list[str],
    env: dict[str, str],
    issuer: FakeOkta,
    org: FakeOrg,
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    code = main(
        args,
        environ=env,
        transport=issuer.token_only_transport(org.transport()),
        keychain=lambda s, a: None,
        prompt_password=lambda: PASSWORD,
    )
    out, err = capsys.readouterr()
    return code, out, err


def test_default_is_a_dry_run_that_calls_nothing(
    env: dict[str, str], issuer: FakeOkta, capsys: pytest.CaptureFixture[str]
) -> None:
    org = FakeOrg()
    code, out, _ = run([], env, issuer, org, capsys)

    assert code == 0
    assert "dry run" in out.lower()
    for s in SEED_USERS:
        assert login_for(s.slug) in out
    assert org.requests == []
    assert issuer.requests == []


def test_apply_uses_the_seeder_app_and_its_write_scopes(
    env: dict[str, str], issuer: FakeOkta, capsys: pytest.CaptureFixture[str]
) -> None:
    org = FakeOrg()
    code, out, _ = run(["--apply"], env, issuer, org, capsys)

    assert code == 0
    assert len(org.users) == len(SEED_USERS)
    token = parse_qs(issuer.token_requests[-1].content.decode())
    assert token["scope"] == ["okta.users.manage okta.groups.manage okta.authenticators.read"]
    claims = jwt.decode(token["client_assertion"][0], options={"verify_signature": False})
    assert claims["iss"] == "0oaSEEDER"
    assert "todo" in out
    assert PASSWORD not in out


def test_teardown_without_apply_only_lists(
    env: dict[str, str], issuer: FakeOkta, capsys: pytest.CaptureFixture[str]
) -> None:
    org = FakeOrg()
    run(["--apply"], env, issuer, org, capsys)
    writes = len(org.writes)

    code, out, _ = run(["--teardown"], env, issuer, org, capsys)

    assert code == 0
    assert "dry run" in out.lower()
    assert len(org.writes) == writes


def test_teardown_apply_removes_seed_data(
    env: dict[str, str], issuer: FakeOkta, capsys: pytest.CaptureFixture[str]
) -> None:
    org = FakeOrg()
    run(["--apply"], env, issuer, org, capsys)
    code, _, _ = run(["--teardown", "--apply"], env, issuer, org, capsys)
    assert code == 0
    assert org.users == {}


def test_apply_without_seed_email_explains_the_free_org_rule(
    env: dict[str, str], issuer: FakeOkta, capsys: pytest.CaptureFixture[str]
) -> None:
    del env["OKTA_SEED_EMAIL"]
    org = FakeOrg()
    code, _, err = run(["--apply"], env, issuer, org, capsys)
    assert code == 2
    assert "OKTA_SEED_EMAIL" in err
    assert "domain" in err
    assert org.requests == []


def test_non_dev_org_is_refused_before_any_request(
    env: dict[str, str], issuer: FakeOkta, capsys: pytest.CaptureFixture[str]
) -> None:
    env["OKTA_ORG_URL"] = "https://acme.okta.com"
    org = FakeOrg()
    code, _, err = run(["--apply"], env, issuer, org, capsys)
    assert code == 2
    assert "dev orgs" in err
    assert org.requests == []
    assert issuer.requests == []
