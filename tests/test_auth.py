from __future__ import annotations

from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from okta_mfa_audit.auth import OktaAuth, OktaAuthError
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


def test_api_requests_present_the_token_with_a_request_bound_dpop_proof(
    okta: FakeOkta, client_key: rsa.RSAPrivateKey, clock: FakeClock
) -> None:
    response = make_client(okta, client_key, clock).get("/api/v1/users", params={"limit": "200"})

    assert response.status_code == 200
    [api_request] = okta.api_requests
    assert api_request.headers["Authorization"] == "DPoP access-token-1"

    proof = api_request.headers["DPoP"]
    header = jwt.get_unverified_header(proof)
    token_proof_jwk = jwt.get_unverified_header(okta.token_requests[-1].headers["DPoP"])["jwk"]
    assert header["jwk"] == token_proof_jwk, "API proofs must use the key the token is bound to"
    claims = jwt.decode(proof, jwt.PyJWK(header["jwk"]).key, algorithms=["RS256"])
    assert claims["htm"] == "GET"
    assert claims["htu"] == f"{ORG_URL}/api/v1/users", "htu excludes the query string"
    # RFC 9449 ath: base64url(SHA-256(access token)), precomputed for "access-token-1".
    assert claims["ath"] == "xbDyM5Wjs8mTAhnyPZlETAJ9RLSTjApm6mLfP1ASgro"
    assert claims["iat"] == int(clock.now)


def test_token_is_reused_until_shortly_before_expiry_then_refreshed(
    okta: FakeOkta, client_key: rsa.RSAPrivateKey, clock: FakeClock
) -> None:
    client = make_client(okta, client_key, clock)  # Okta issues 3600s tokens

    client.get("/api/v1/users")
    client.get("/api/v1/users")
    assert len(okta.token_requests) == 2, "one nonce challenge + one token, then cached"

    clock.advance(3500)  # 100s left: still comfortably valid
    client.get("/api/v1/users")
    assert len(okta.token_requests) == 2

    clock.advance(60)  # 40s left: inside the refresh margin
    client.get("/api/v1/users")
    assert len(okta.token_requests) == 3, "known nonce is reused, so no second challenge"
    assert okta.api_requests[-1].headers["Authorization"] == "DPoP access-token-2"


def test_rejected_token_is_refreshed_and_the_request_retried_once(
    okta: FakeOkta, client_key: rsa.RSAPrivateKey, clock: FakeClock
) -> None:
    client = make_client(okta, client_key, clock)
    client.get("/api/v1/users")
    okta.revoke_tokens()

    response = client.get("/api/v1/users")

    assert response.status_code == 200
    statuses = [r.headers["Authorization"] for r in okta.api_requests]
    assert statuses == ["DPoP access-token-1", "DPoP access-token-1", "DPoP access-token-2"]


def test_persistent_401_is_returned_after_a_single_retry(
    okta: FakeOkta, client_key: rsa.RSAPrivateKey, clock: FakeClock
) -> None:
    okta.reject_all_tokens = True

    response = make_client(okta, client_key, clock).get("/api/v1/users")

    assert response.status_code == 401
    assert len(okta.api_requests) == 2


def test_token_endpoint_error_is_raised_with_okta_reason_and_no_secrets(
    okta: FakeOkta, client_key: rsa.RSAPrivateKey, clock: FakeClock
) -> None:
    okta.token_error = (401, "invalid_client", "The client_assertion signature is invalid.")

    with pytest.raises(OktaAuthError) as exc:
        make_client(okta, client_key, clock).get("/api/v1/users")

    message = str(exc.value)
    assert "invalid_client" in message
    assert "The client_assertion signature is invalid." in message
    [token_request] = okta.token_requests
    for secret in (form(token_request)["client_assertion"][0], token_request.headers["DPoP"]):
        assert secret not in message
        assert secret not in repr(exc.value)
    assert "PRIVATE KEY" not in message


def test_non_json_token_endpoint_failure_reports_the_status(
    okta: FakeOkta, client_key: rsa.RSAPrivateKey, clock: FakeClock
) -> None:
    okta.token_error = (503, "", "")
    with pytest.raises(OktaAuthError, match="503"):
        make_client(okta, client_key, clock).get("/api/v1/users")


def test_repeated_nonce_challenge_fails_instead_of_looping(
    okta: FakeOkta, client_key: rsa.RSAPrivateKey, clock: FakeClock
) -> None:
    okta.rotate_nonce_every_request = True

    with pytest.raises(OktaAuthError, match="use_dpop_nonce"):
        make_client(okta, client_key, clock).get("/api/v1/users")
    assert len(okta.token_requests) == 2
