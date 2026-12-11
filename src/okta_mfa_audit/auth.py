"""OAuth 2.0 client-credentials auth for Okta management APIs.

Uses the org authorization server with a private_key_jwt client assertion
(Okta does not accept client secrets for its own APIs).
"""

from __future__ import annotations

import base64
import hashlib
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
# Refresh this long before Okta's stated expiry, so a token never expires mid-request.
REFRESH_MARGIN_SECONDS = 60


class OktaAuthError(Exception):
    """Okta refused to issue a token.

    Carries only Okta's error code and description: never the client
    assertion, DPoP proof, access token, or key material.
    """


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
        self._expires_at = 0.0
        self.granted_scopes: tuple[str, ...] = ()
        self.token_type: str | None = None
        # Ephemeral DPoP key: lives only in this process, so a leaked access
        # token is useless without it.
        self._dpop_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._dpop_jwk = RSAAlgorithm.to_jwk(self._dpop_key.public_key(), as_dict=True)
        self._dpop_nonce: str | None = None

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        token = self._access_token
        if token is None or self._clock() >= self._expires_at - REFRESH_MARGIN_SECONDS:
            token = yield from self._refresh_token()
        self._sign(request, token)
        response = yield request

        if response.status_code == 401:
            # Token revoked or expired early: refresh once and retry. A second
            # 401 is returned as-is for the caller to handle.
            token = yield from self._refresh_token()
            self._sign(request, token)
            yield request

    def _refresh_token(self) -> Generator[httpx.Request, httpx.Response, str]:
        requested_at = self._clock()
        token_response = yield self._token_request()
        if _oauth_error(token_response) == "use_dpop_nonce":
            self._dpop_nonce = token_response.headers.get("dpop-nonce")
            token_response = yield self._token_request()
        if token_response.status_code != 200:
            raise _token_error(token_response)
        payload = token_response.json()
        token: str = payload["access_token"]
        self._access_token = token
        self._expires_at = requested_at + float(payload["expires_in"])
        self.granted_scopes = tuple(str(payload.get("scope", "")).split())
        self.token_type = payload.get("token_type")
        return token

    def _sign(self, request: httpx.Request, access_token: str) -> None:
        htu = str(request.url.copy_with(query=None, fragment=None))
        request.headers["Authorization"] = f"DPoP {access_token}"
        request.headers["DPoP"] = self._dpop_proof(request.method, htu, access_token=access_token)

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

    def _dpop_proof(self, method: str, url: str, *, access_token: str | None = None) -> str:
        claims: dict[str, object] = {
            "htm": method,
            "htu": url,
            "iat": int(self._clock()),
            "jti": uuid.uuid4().hex,
        }
        if access_token is None:
            # Token endpoint proof: carries the authorization server's nonce.
            if self._dpop_nonce is not None:
                claims["nonce"] = self._dpop_nonce
        else:
            # Resource proof: binds to the token via its hash (RFC 9449 section 4.2).
            claims["ath"] = _b64url(hashlib.sha256(access_token.encode()).digest())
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


def _token_error(response: httpx.Response) -> OktaAuthError:
    try:
        body = response.json()
    except ValueError:
        body = None
    if isinstance(body, dict) and isinstance(body.get("error"), str):
        description = body.get("error_description")
        detail = f": {description}" if isinstance(description, str) else ""
        return OktaAuthError(
            f"Okta token request failed ({response.status_code}) {body['error']}{detail}"
        )
    return OktaAuthError(f"Okta token request failed with HTTP {response.status_code}")


def _oauth_error(response: httpx.Response) -> str | None:
    if response.status_code < 400:
        return None
    try:
        error = response.json().get("error")
    except ValueError:
        return None
    return error if isinstance(error, str) else None


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
