from __future__ import annotations

import base64
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from okta_mfa_audit.config import ConfigError, load_credentials, merge_env, parse_dotenv

ORG = "https://integrator-0000000.okta.com"


def pem(key: rsa.RSAPrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def b64_der(key: rsa.RSAPrivateKey) -> str:
    """The format keygen stores in the macOS keychain."""
    der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return base64.b64encode(der).decode()


def no_keychain(service: str, account: str) -> str | None:
    return None


def base_env(**extra: str) -> dict[str, str]:
    return {"OKTA_ORG_URL": ORG, "OKTA_CLIENT_ID": "0oaREADER", "OKTA_KEY_ID": "kid-r", **extra}


def same_key(a: rsa.RSAPrivateKey, b: rsa.RSAPrivateKey) -> bool:
    return a.private_numbers() == b.private_numbers()


def test_reader_credentials_from_keychain(client_key: rsa.RSAPrivateKey) -> None:
    calls: list[tuple[str, str]] = []

    def keychain(service: str, account: str) -> str | None:
        calls.append((service, account))
        return b64_der(client_key)

    creds = load_credentials(base_env(), role="reader", keychain=keychain)

    assert calls == [("okta-mfa-audit", "reader")]
    assert creds.org_url == ORG
    assert creds.client_id == "0oaREADER"
    assert creds.key_id == "kid-r"
    assert same_key(creds.private_key, client_key)


def test_seeder_uses_its_own_variables_and_keychain_account(
    client_key: rsa.RSAPrivateKey,
) -> None:
    env = base_env(OKTA_SEED_CLIENT_ID="0oaSEEDER", OKTA_SEED_KEY_ID="kid-s")
    seen: list[str] = []

    def keychain(service: str, account: str) -> str | None:
        seen.append(account)
        return b64_der(client_key)

    creds = load_credentials(env, role="seeder", keychain=keychain)

    assert (creds.client_id, creds.key_id) == ("0oaSEEDER", "kid-s")
    assert seen == ["seeder"]


def test_inline_pem_beats_path_beats_keychain(
    client_key: rsa.RSAPrivateKey, tmp_path: Path
) -> None:
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_file = tmp_path / "reader.pem"
    key_file.write_text(pem(other))
    key_file.chmod(0o600)

    inline = load_credentials(
        base_env(OKTA_PRIVATE_KEY=pem(client_key), OKTA_PRIVATE_KEY_PATH=str(key_file)),
        keychain=lambda s, a: b64_der(other),
    )
    from_path = load_credentials(
        base_env(OKTA_PRIVATE_KEY_PATH=str(key_file)), keychain=lambda s, a: b64_der(client_key)
    )

    assert same_key(inline.private_key, client_key)
    assert same_key(from_path.private_key, other)


def test_org_url_trailing_slash_is_normalised(client_key: rsa.RSAPrivateKey) -> None:
    creds = load_credentials(
        base_env(OKTA_ORG_URL=ORG + "/", OKTA_PRIVATE_KEY=pem(client_key)), keychain=no_keychain
    )
    assert creds.org_url == ORG


def test_all_missing_variables_are_named_together() -> None:
    with pytest.raises(ConfigError) as exc:
        load_credentials({}, keychain=no_keychain)
    for name in ("OKTA_ORG_URL", "OKTA_CLIENT_ID", "OKTA_KEY_ID"):
        assert name in str(exc.value)


def test_missing_key_explains_every_source() -> None:
    with pytest.raises(ConfigError) as exc:
        load_credentials(base_env(), keychain=no_keychain)
    message = str(exc.value)
    assert "OKTA_PRIVATE_KEY" in message
    assert "OKTA_PRIVATE_KEY_PATH" in message
    assert "keychain" in message


@pytest.mark.parametrize(
    ("url", "hint"),
    [
        ("https://integrator-0000000-admin.okta.com", "-admin"),
        ("http://integrator-0000000.okta.com", "https"),
        ("https://integrator-0000000.okta.com/oauth2/default", "org authorization server"),
        ("integrator-0000000.okta.com", "https"),
    ],
)
def test_org_url_mistakes_are_rejected_with_a_hint(
    url: str, hint: str, client_key: rsa.RSAPrivateKey
) -> None:
    with pytest.raises(ConfigError, match=hint):
        load_credentials(
            base_env(OKTA_ORG_URL=url, OKTA_PRIVATE_KEY=pem(client_key)), keychain=no_keychain
        )


def test_key_file_readable_by_others_is_refused(
    client_key: rsa.RSAPrivateKey, tmp_path: Path
) -> None:
    key_file = tmp_path / "reader.pem"
    key_file.write_text(pem(client_key))
    key_file.chmod(0o644)

    with pytest.raises(ConfigError, match="chmod 600"):
        load_credentials(base_env(OKTA_PRIVATE_KEY_PATH=str(key_file)), keychain=no_keychain)


def test_missing_key_file_names_the_variable(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="OKTA_PRIVATE_KEY_PATH"):
        load_credentials(
            base_env(OKTA_PRIVATE_KEY_PATH=str(tmp_path / "nope.pem")), keychain=no_keychain
        )


def test_unparseable_key_error_does_not_echo_the_value() -> None:
    garbage = "-----BEGIN PRIVATE KEY-----\nTOP-SECRET-NOT-A-KEY\n-----END PRIVATE KEY-----"
    with pytest.raises(ConfigError) as exc:
        load_credentials(base_env(OKTA_PRIVATE_KEY=garbage), keychain=no_keychain)
    assert "TOP-SECRET" not in str(exc.value)
    assert exc.value.__cause__ is None, "chained exceptions can carry the key text"
    assert "OKTA_PRIVATE_KEY" in str(exc.value)


def test_credentials_repr_hides_the_private_key(client_key: rsa.RSAPrivateKey) -> None:
    creds = load_credentials(base_env(OKTA_PRIVATE_KEY=pem(client_key)), keychain=no_keychain)
    text = repr(creds) + str(creds)
    assert "private_key" not in text
    assert str(client_key.private_numbers().d) not in text


def test_dotenv_parsing_handles_comments_quotes_and_export() -> None:
    text = """
# a comment
OKTA_ORG_URL=https://integrator-0000000.okta.com   # trailing comment
export OKTA_CLIENT_ID="0oaREADER"
OKTA_KEY_ID='kid=with=equals'
EMPTY=
"""
    assert parse_dotenv(text) == {
        "OKTA_ORG_URL": "https://integrator-0000000.okta.com",
        "OKTA_CLIENT_ID": "0oaREADER",
        "OKTA_KEY_ID": "kid=with=equals",
        "EMPTY": "",
    }


def test_dotenv_syntax_error_reports_line_not_content() -> None:
    with pytest.raises(ConfigError) as exc:
        parse_dotenv("OKTA_ORG_URL=x\nthis line has SECRET-VALUE and no equals\n")
    assert "line 2" in str(exc.value)
    assert "SECRET-VALUE" not in str(exc.value)


def test_process_environment_overrides_dotenv() -> None:
    merged = merge_env(
        process={"OKTA_KEY_ID": "from-shell"},
        dotenv={"OKTA_KEY_ID": "from-file", "OKTA_CLIENT_ID": "c"},
    )
    assert merged == {"OKTA_KEY_ID": "from-shell", "OKTA_CLIENT_ID": "c"}
