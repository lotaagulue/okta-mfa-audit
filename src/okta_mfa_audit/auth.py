"""OAuth 2.0 client-credentials auth for Okta management APIs.

Uses the org authorization server with a private_key_jwt client assertion
(Okta does not accept client secrets for its own APIs).
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable, Generator, Sequence
from urllib.parse import urlencode

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
ASSERTION_LIFETIME_SECONDS = 300


class OktaAuth(httpx.Auth):
    requires_response_body = True

    def __init__(
        self,
        *,
        org_url: str,
        client_id: str,
        key_id: str,
        private_key: rsa.RSAPrivateKey,
        scopes: Sequence[str],
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._token_url = f"{org_url.rstrip('/')}/oauth2/v1/token"
        self._client_id = client_id
        self._key_id = key_id
        self._private_key = private_key
        self._scopes = tuple(scopes)
        self._clock = clock
        self._access_token: str | None = None
        # Ephemeral DPoP key: lives only in this process, so a leaked access
        # token is useless without it.
        self._dpop_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._dpop_jwk = RSAAlgorithm.to_jwk(self._dpop_key.public_key(), as_dict=True)
        self._dpop_nonce: str | None = None

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        if self._access_token is None:
            token_response = yield self._token_request()
            if _oauth_error(token_response) == "use_dpop_nonce":
                self._dpop_nonce = token_response.headers.get("dpop-nonce")
                token_response = yield self._token_request()
            self._access_token = token_response.json()["access_token"]
        request.headers["Authorization"] = f"Bearer {self._access_token}"
        yield request

    def _token_request(self) -> httpx.Request:
        body = urlencode(
            {
                "grant_type": "client_credentials",
                "scope": " ".join(self._scopes),
                "client_assertion_type": CLIENT_ASSERTION_TYPE,
                "client_assertion": self._client_assertion(),
            }
        )
        return httpx.Request(
            "POST",
            self._token_url,
            content=body,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "DPoP": self._dpop_proof("POST", self._token_url),
            },
        )

    def _dpop_proof(self, method: str, url: str) -> str:
        claims: dict[str, object] = {
            "htm": method,
            "htu": url,
            "iat": int(self._clock()),
            "jti": uuid.uuid4().hex,
        }
        if self._dpop_nonce is not None:
            claims["nonce"] = self._dpop_nonce
        return jwt.encode(
            claims,
            self._dpop_key,
            algorithm="RS256",
            headers={"typ": "dpop+jwt", "jwk": self._dpop_jwk},
        )

    def _client_assertion(self) -> str:
        now = int(self._clock())
        claims = {
            "iss": self._client_id,
            "sub": self._client_id,
            "aud": self._token_url,
            "iat": now,
            "exp": now + ASSERTION_LIFETIME_SECONDS,
            "jti": uuid.uuid4().hex,
        }
        return jwt.encode(
            claims, self._private_key, algorithm="RS256", headers={"kid": self._key_id}
        )


def _oauth_error(response: httpx.Response) -> str | None:
    if response.status_code < 400:
        return None
    try:
        error = response.json().get("error")
    except ValueError:
        return None
    return error if isinstance(error, str) else None
