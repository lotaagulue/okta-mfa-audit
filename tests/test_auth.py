from __future__ import annotations

from urllib.parse import parse_qs

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from okta_mfa_audit.auth import OktaAuth
from tests.fake_okta import CLIENT_ID, KEY_ID, ORG_URL, TOKEN_URL, FakeClock, FakeOkta


def make_client(
    okta: FakeOkta,
    key: rsa.RSAPrivateKey,
    clock: FakeClock,
    scopes: tuple[str, ...] = ("okta.users.read",),
) -> httpx.Client:
    auth = OktaAuth(
        org_url=ORG_URL,
        client_id=CLIENT_ID,
        key_id=KEY_ID,
        private_key=key,
        scopes=scopes,
        clock=clock,
    )
    return httpx.Client(base_url=ORG_URL, auth=auth, transport=okta.transport())


def form(request: httpx.Request) -> dict[str, list[str]]:
    return parse_qs(request.content.decode())


def test_token_request_authenticates_with_signed_client_assertion(
    okta: FakeOkta, client_key: rsa.RSAPrivateKey, clock: FakeClock
) -> None:
    make_client(okta, client_key, clock, ("okta.users.read", "okta.groups.read")).get(
        "/api/v1/users"
    )

    token_request = okta.token_requests[-1]
    assert token_request.method == "POST"
    body = form(token_request)
    assert body["grant_type"] == ["client_credentials"]
    assert body["scope"] == ["okta.users.read okta.groups.read"]
    assert body["client_assertion_type"] == [
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    ]

    assertion = body["client_assertion"][0]
    header = jwt.get_unverified_header(assertion)
    assert header["alg"] == "RS256"
    assert header["kid"] == KEY_ID
    claims = jwt.decode(
        assertion,
        client_key.public_key(),
        algorithms=["RS256"],
        audience=TOKEN_URL,
        options={"require": ["iss", "sub", "aud", "exp", "iat", "jti"]},
    )
    assert claims["iss"] == CLIENT_ID
    assert claims["sub"] == CLIENT_ID
    assert claims["iat"] == int(clock.now)
    assert 0 < claims["exp"] - claims["iat"] <= 300


def test_each_client_assertion_has_a_unique_jti(
    okta: FakeOkta, client_key: rsa.RSAPrivateKey, clock: FakeClock
) -> None:
    make_client(okta, client_key, clock).get("/api/v1/users")
    make_client(okta, client_key, clock).get("/api/v1/users")

    jtis = {
        jwt.decode(form(r)["client_assertion"][0], options={"verify_signature": False})["jti"]
        for r in okta.token_requests
    }
    assert len(jtis) == len(okta.token_requests)


def test_token_request_answers_the_dpop_nonce_challenge_with_an_ephemeral_key(
    okta: FakeOkta, client_key: rsa.RSAPrivateKey, clock: FakeClock
) -> None:
    make_client(okta, client_key, clock).get("/api/v1/users")

    challenged, accepted = okta.token_requests
    assert "nonce" not in jwt.decode(
        challenged.headers["DPoP"], options={"verify_signature": False}
    )

    proof = accepted.headers["DPoP"]
    header = jwt.get_unverified_header(proof)
    assert header["typ"] == "dpop+jwt"
    assert header["alg"] == "RS256"
    public_jwk = header["jwk"]
    assert "d" not in public_jwk, "DPoP header must carry only the public key"
    claims = jwt.decode(proof, jwt.PyJWK(public_jwk).key, algorithms=["RS256"])
    assert claims["htm"] == "POST"
    assert claims["htu"] == TOKEN_URL
    assert claims["nonce"] == "server-nonce-1"
    assert claims["iat"] == int(clock.now)
    assert claims["jti"]

    client_jwk = jwt.algorithms.RSAAlgorithm.to_jwk(client_key.public_key(), as_dict=True)
    assert public_jwk["n"] != client_jwk["n"], "DPoP key must not be the client-assertion key"
