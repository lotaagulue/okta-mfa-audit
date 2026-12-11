"""Load Okta app credentials from the environment and the macOS keychain.

Private key sources, most explicit first:
  1. ``OKTA_PRIVATE_KEY``       PEM text (CI, from an encrypted secret)
  2. ``OKTA_PRIVATE_KEY_PATH``  PEM file kept outside the repo
  3. macOS keychain item        service ``okta-mfa-audit``, account ``reader``/``seeder``
"""

from __future__ import annotations

import base64
import binascii
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

KEYCHAIN_SERVICE = "okta-mfa-audit"

Role = Literal["reader", "seeder"]
KeychainReader = Callable[[str, str], str | None]

_PREFIX: dict[Role, str] = {"reader": "OKTA_", "seeder": "OKTA_SEED_"}


class ConfigError(Exception):
    """Configuration is missing or invalid. Messages name variables, never values."""


@dataclass(frozen=True)
class AppCredentials:
    org_url: str
    client_id: str
    key_id: str
    private_key: rsa.RSAPrivateKey = field(repr=False)


def load_credentials(
    env: Mapping[str, str], *, role: Role = "reader", keychain: KeychainReader
) -> AppCredentials:
    prefix = _PREFIX[role]
    required = ("OKTA_ORG_URL", f"{prefix}CLIENT_ID", f"{prefix}KEY_ID")
    missing = [name for name in required if not env.get(name)]
    if missing:
        raise ConfigError(f"missing required settings: {', '.join(missing)} (see .env.example)")
    return AppCredentials(
        org_url=_validate_org_url(env["OKTA_ORG_URL"]),
        client_id=env[f"{prefix}CLIENT_ID"],
        key_id=env[f"{prefix}KEY_ID"],
        private_key=_load_private_key(env, prefix, role, keychain),
    )


def _validate_org_url(raw: str) -> str:
    url = urlsplit(raw.strip())
    if url.scheme != "https" or not url.hostname:
        raise ConfigError("OKTA_ORG_URL must be an https URL, e.g. https://integrator-NNN.okta.com")
    if url.hostname.split(".")[0].endswith("-admin"):
        raise ConfigError(
            "OKTA_ORG_URL is the Admin Console host; drop '-admin' to use the API host"
        )
    if url.path.strip("/") or url.query or url.fragment:
        raise ConfigError(
            "OKTA_ORG_URL must be the bare org URL. Okta management APIs need the org "
            "authorization server, not a custom one such as /oauth2/default"
        )
    return f"https://{url.netloc}"


def _load_private_key(
    env: Mapping[str, str], prefix: str, role: Role, keychain: KeychainReader
) -> rsa.RSAPrivateKey:
    inline_var, path_var = f"{prefix}PRIVATE_KEY", f"{prefix}PRIVATE_KEY_PATH"
    if inline := env.get(inline_var):
        return _parse_key(inline, source=inline_var)
    if path := env.get(path_var):
        return _parse_key(_read_key_file(Path(path), path_var), source=path_var)
    stored = keychain(KEYCHAIN_SERVICE, role)
    if stored is not None:
        return _parse_key(stored, source=f"keychain item {KEYCHAIN_SERVICE}/{role}")
    raise ConfigError(
        f"no private key found: set {inline_var} or {path_var}, or store it in the macOS "
        f"keychain (service={KEYCHAIN_SERVICE}, account={role})"
    )


def _read_key_file(path: Path, var: str) -> str:
    try:
        mode = path.stat().st_mode
    except FileNotFoundError:
        raise ConfigError(f"{var} points to a file that does not exist") from None
    if mode & 0o077:
        raise ConfigError(
            f"{var} is readable by other users; run: chmod 600 <file> "
            "(and keep it outside the repository)"
        )
    return path.read_text()


def _parse_key(text: str, *, source: str) -> rsa.RSAPrivateKey:
    data = text.strip()
    try:
        if data.startswith("-----BEGIN"):
            key = serialization.load_pem_private_key(data.encode(), password=None)
        else:
            der = base64.b64decode(data, validate=True)
            key = serialization.load_der_private_key(der, password=None)
    except (ValueError, TypeError, binascii.Error, UnsupportedAlgorithm):
        # Raise outside the except block's chain: parser errors can quote key bytes.
        key = None
    if key is None:
        raise ConfigError(f"{source}: not a valid unencrypted RSA private key (PEM or base64 DER)")
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ConfigError(f"{source}: private key must be RSA")
    return key


def parse_dotenv(text: str) -> dict[str, str]:
    """Parse a minimal .env file: KEY=VALUE, ``export``, quotes, ``#`` comments."""
    values: dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = line.removeprefix("export ").lstrip()
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep or not key.isidentifier():
            raise ConfigError(f".env line {number}: expected KEY=VALUE")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        else:
            value = value.split(" #", 1)[0].rstrip()
        values[key] = value
    return values


def merge_env(*, process: Mapping[str, str], dotenv: Mapping[str, str]) -> dict[str, str]:
    """Variables already set in the process environment win over the .env file."""
    return {**dotenv, **process}


def read_macos_keychain(service: str, account: str) -> str | None:
    """Return a generic-password item from the login keychain, or None if absent."""
    if sys.platform != "darwin":
        return None
    result = subprocess.run(  # noqa: S603 - fixed binary, no shell, no user-controlled args
        ["/usr/bin/security", "find-generic-password", "-s", service, "-a", account, "-w"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    return result.stdout.strip()
