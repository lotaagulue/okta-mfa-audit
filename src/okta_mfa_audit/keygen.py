"""Generate the RSA key pair an Okta API Services app authenticates with.

The private key goes straight into the macOS login keychain in the format
config.py reads (single-line base64 PKCS#8 DER); only the public JWK is shown.
"""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from okta_mfa_audit.config import KEYCHAIN_SERVICE, ConfigError

KeychainWriter = Callable[[str, str, str], None]


@dataclass(frozen=True)
class KeyPair:
    public_jwk: dict[str, str]
    private_key_b64der: str = field(repr=False)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def generate_keypair() -> KeyPair:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    numbers = key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "e": _b64url(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
        "n": _b64url(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
    }
    # RFC 7638 thumbprint as kid, so the key ID is known before upload.
    canonical = json.dumps(jwk, separators=(",", ":"), sort_keys=True).encode()
    kid = _b64url(hashlib.sha256(canonical).digest())
    der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return KeyPair(
        public_jwk={**jwk, "kid": kid, "alg": "RS256", "use": "sig"},
        private_key_b64der=base64.b64encode(der).decode(),
    )


def write_macos_keychain(service: str, account: str, secret: str) -> None:
    if sys.platform != "darwin":
        raise ConfigError(
            "keygen stores keys in the macOS keychain; on other systems generate a key "
            "pair with openssl and use OKTA_PRIVATE_KEY_PATH"
        )
    # The secret is passed as an argument (the `security` CLI has no stdin option),
    # so it is briefly visible to other local processes, e.g. via ps.
    try:
        _run_security(service, account, secret)
    except subprocess.CalledProcessError as exc:
        # Never chain or print the exception: its cmd attribute contains the key.
        raise ConfigError(
            f"could not store the key in the keychain (security exited {exc.returncode})"
        ) from None


def _run_security(service: str, account: str, secret: str) -> None:
    subprocess.run(  # noqa: S603 - fixed binary, no shell
        [
            "/usr/bin/security",
            "add-generic-password",
            "-U",
            "-s",
            service,
            "-a",
            account,
            "-l",
            f"{service} ({account})",
            "-w",
            secret,
        ],
        check=True,
        capture_output=True,
    )


def run_keygen(role: str, writer: KeychainWriter) -> None:
    pair = generate_keypair()
    writer(KEYCHAIN_SERVICE, role, pair.private_key_b64der)
    print(f"Private key stored in keychain: service={KEYCHAIN_SERVICE} account={role}")
    print(
        f"Key ID (kid), use as OKTA_{'' if role == 'reader' else 'SEED_'}KEY_ID: "
        f"{pair.public_jwk['kid']}"
    )
    print("Public JWK to paste into the Okta app (Client Credentials -> Public keys):")
    print(json.dumps(pair.public_jwk, indent=2))
