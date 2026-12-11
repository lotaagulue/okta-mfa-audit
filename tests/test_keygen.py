from __future__ import annotations

import json

import pytest

from okta_mfa_audit.cli import main
from okta_mfa_audit.config import load_credentials
from okta_mfa_audit.keygen import generate_keypair


def test_public_jwk_has_no_private_members_and_a_thumbprint_kid() -> None:
    pair = generate_keypair()
    assert set(pair.public_jwk) == {"kty", "e", "n", "kid", "alg", "use"}
    assert pair.public_jwk["alg"] == "RS256"
    assert len(pair.public_jwk["kid"]) == 43  # base64url SHA-256, RFC 7638


def test_stored_private_key_loads_through_the_config_keychain_path() -> None:
    pair = generate_keypair()
    creds = load_credentials(
        {
            "OKTA_ORG_URL": "https://integrator-0000000.okta.com",
            "OKTA_CLIENT_ID": "0oa1",
            "OKTA_KEY_ID": pair.public_jwk["kid"],
        },
        keychain=lambda service, account: pair.private_key_b64der,
    )
    assert creds.private_key.key_size == 3072


def test_keygen_command_stores_privately_and_prints_only_public_parts(
    capsys: pytest.CaptureFixture[str],
) -> None:
    stored: list[tuple[str, str, str]] = []

    code = main(["keygen", "seeder"], keychain_writer=lambda s, a, v: stored.append((s, a, v)))

    out = capsys.readouterr().out
    [(service, account, secret)] = stored
    assert (code, service, account) == (0, "okta-mfa-audit", "seeder")
    assert secret not in out
    jwk = json.loads(out[out.index("{") :])
    assert "d" not in jwk
    assert jwk["kid"] in out.split("{")[0]


def test_keychain_failure_never_exposes_the_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import subprocess

    from okta_mfa_audit import keygen

    def failing(service: str, account: str, secret: str) -> None:
        raise subprocess.CalledProcessError(45, ["/usr/bin/security", "-w", secret])

    monkeypatch.setattr(keygen, "_run_security", failing)
    monkeypatch.setattr("sys.platform", "darwin")

    code = main(["keygen", "reader"], keychain_writer=keygen.write_macos_keychain)

    out, err = capsys.readouterr()
    assert code == 2
    assert "security exited 45" in err
    assert "-w" not in out + err
