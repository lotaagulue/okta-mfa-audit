from __future__ import annotations

import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from okta_mfa_audit.cli import main
from tests.fake_okta import ORG_URL, FakeOkta


@pytest.fixture
def env(client_key: rsa.RSAPrivateKey) -> dict[str, str]:
    der = client_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return {
        "OKTA_ORG_URL": ORG_URL,
        "OKTA_CLIENT_ID": "0oaREADER",
        "OKTA_KEY_ID": "kid-r",
        "OKTA_PRIVATE_KEY": base64.b64encode(der).decode(),
    }


def run(
    okta: FakeOkta, env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> tuple[int, str, str]:
    code = main(["check-auth"], environ=env, transport=okta.transport(), keychain=lambda s, a: None)
    out, err = capsys.readouterr()
    return code, out, err


def test_success_reports_granted_scopes_and_api_reachability(
    okta: FakeOkta, env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = run(okta, env, capsys)

    assert code == 0
    assert "okta.users.read okta.authenticators.read" in out
    assert "DPoP" in out
    users, authenticators = okta.api_requests
    assert users.url.path == "/api/v1/users"
    assert users.url.params["limit"] == "1"
    assert authenticators.url.path == "/api/v1/authenticators"


def test_output_never_includes_user_data(
    okta: FakeOkta, env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    okta.users = [{"id": "00uSECRETID", "profile": {"login": "person@example.com"}}]
    code, out, err = run(okta, env, capsys)
    assert code == 0
    for leaked in ("00uSECRETID", "person@example.com"):
        assert leaked not in out + err


def test_missing_configuration_exits_2_naming_the_variable(
    okta: FakeOkta, env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    del env["OKTA_CLIENT_ID"]
    code, _, err = run(okta, env, capsys)
    assert code == 2
    assert "OKTA_CLIENT_ID" in err
    assert okta.requests == []


def test_token_rejection_exits_2_with_okta_reason(
    okta: FakeOkta, env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    okta.token_error = (401, "invalid_client", "The client_assertion signature is invalid.")
    code, _, err = run(okta, env, capsys)
    assert code == 2
    assert "invalid_client" in err


def test_forbidden_exits_2_and_points_at_scope_and_admin_role(
    okta: FakeOkta, env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    okta.api_error = (
        403,
        {
            "errorCode": "E0000006",
            "errorSummary": "You do not have permission to perform the requested action",
        },
    )
    code, _, err = run(okta, env, capsys)
    assert code == 2
    assert "403" in err
    assert "E0000006" in err
    assert "okta.users.read" in err
    assert "okta.authenticators.read" in err
    assert "admin role" in err.lower()
