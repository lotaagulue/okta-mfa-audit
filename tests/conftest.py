from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.fake_okta import ORG_URL, FakeClock, FakeOkta


@pytest.fixture(scope="session")
def client_key() -> rsa.RSAPrivateKey:
    """Stands in for the app's private key registered in Okta (test-only, generated per run)."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def okta(client_key: rsa.RSAPrivateKey) -> FakeOkta:
    return FakeOkta(org_url=ORG_URL, client_public_key=client_key.public_key())
