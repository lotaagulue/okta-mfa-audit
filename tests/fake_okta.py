"""An in-memory stand-in for the Okta org authorization server and management API.

It plays Okta's side of the protocol: it records every request so tests can
assert on what the client sent, and its responses follow Okta's documented
shapes. It does not verify signatures itself; tests do that explicitly.
"""

from __future__ import annotations

import itertools
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qs

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

ORG_URL = "https://example.okta.com"
TOKEN_URL = f"{ORG_URL}/oauth2/v1/token"
CLIENT_ID = "0oaTESTCLIENT"
KEY_ID = "test-kid"


class FakeClock:
    def __init__(self, start: float | None = None) -> None:
        self.now = start if start is not None else time.time()

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@dataclass
class FakeOkta:
    org_url: str
    client_public_key: rsa.RSAPublicKey
    expires_in: int = 3600
    # Okta's DPoP-required apps reject token requests without a proof, then
    # challenge proofs that lack the current server nonce.
    dpop_nonce: str = "server-nonce-1"
    requests: list[httpx.Request] = field(default_factory=list)
    valid_tokens: set[str] = field(default_factory=set)
    reject_all_tokens: bool = False
    # When set, the token endpoint fails with this (status, error, description).
    token_error: tuple[int, str, str] | None = None
    rotate_nonce_every_request: bool = False
    users: list[dict[str, object]] = field(default_factory=list)
    groups_by_user: dict[str, list[dict[str, object]]] = field(default_factory=dict)
    enrollments_by_user: dict[str, list[dict[str, object]]] = field(default_factory=dict)
    factors_by_user: dict[str, list[dict[str, object]]] = field(default_factory=dict)
    authenticators: list[dict[str, object]] = field(
        default_factory=lambda: [
            {"key": "okta_email", "status": "ACTIVE", "settings": {"allowedFor": "any"}},
            {"key": "phone_number", "status": "ACTIVE", "settings": {"allowedFor": "any"}},
        ]
    )
    # When set, every authorised API call fails with this (status, Okta error body).
    api_error: tuple[int, dict[str, object]] | None = None
    _token_counter: itertools.count[int] = field(default_factory=lambda: itertools.count(1))

    @property
    def token_url(self) -> str:
        return f"{self.org_url}/oauth2/v1/token"

    @property
    def token_requests(self) -> list[httpx.Request]:
        return [r for r in self.requests if str(r.url) == self.token_url]

    @property
    def api_requests(self) -> list[httpx.Request]:
        return [r for r in self.requests if r.url.path.startswith("/api/")]

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def token_only_transport(self, api: httpx.MockTransport) -> httpx.MockTransport:
        """Issue tokens here; send every API call to another fake (e.g. FakeOrg)."""

        def route(request: httpx.Request) -> httpx.Response:
            if str(request.url) == self.token_url:
                return self._handle(request)
            return api.handle_request(request)

        return httpx.MockTransport(route)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        # Snapshot: clients may re-sign and resend the same Request object.
        self.requests.append(
            httpx.Request(
                request.method, request.url, headers=request.headers.copy(), content=request.read()
            )
        )
        if str(request.url) == self.token_url:
            return self._token(request)
        if request.url.path.startswith("/api/"):
            return self._api(request)
        return httpx.Response(404, json={"errorCode": "E0000022"})

    def _token(self, request: httpx.Request) -> httpx.Response:
        if self.token_error is not None:
            status, error, description = self.token_error
            if not error:
                return httpx.Response(status, text="upstream unavailable")
            return _oauth_error(status, error, description)
        if self.rotate_nonce_every_request:
            self.dpop_nonce = f"{self.dpop_nonce}+"
        proof = request.headers.get("DPoP")
        if proof is None:
            return _oauth_error(400, "invalid_dpop_proof", "The DPoP proof JWT header is missing.")
        if jwt.decode(proof, options={"verify_signature": False}).get("nonce") != self.dpop_nonce:
            return _oauth_error(
                400,
                "use_dpop_nonce",
                "Authorization server requires nonce in DPoP proof.",
                headers={"dpop-nonce": self.dpop_nonce},
            )
        token = f"access-token-{next(self._token_counter)}"
        self.valid_tokens.add(token)
        return httpx.Response(
            200,
            json={
                "token_type": "DPoP",
                "expires_in": self.expires_in,
                "access_token": token,
                "scope": " ".join(parse_qs(request.content.decode()).get("scope", [""])),
            },
        )

    def revoke_tokens(self) -> None:
        """Simulate Okta invalidating every issued token (e.g. app key rotated)."""
        self.valid_tokens.clear()

    def _api(self, request: httpx.Request) -> httpx.Response:
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        if (
            self.reject_all_tokens
            or scheme != "DPoP"
            or token not in self.valid_tokens
            or "DPoP" not in request.headers
        ):
            return httpx.Response(
                401,
                headers={"WWW-Authenticate": 'DPoP error="invalid_token"'},
                json={"errorCode": "E0000011", "errorSummary": "Invalid token provided"},
            )
        if self.api_error is not None:
            return httpx.Response(self.api_error[0], json=self.api_error[1])
        path = request.url.path
        if path == "/api/v1/authenticators":
            return httpx.Response(200, json=self.authenticators)
        if path == "/api/v1/users":
            return httpx.Response(200, json=self.users)
        for suffix, data in (
            ("/groups", self.groups_by_user),
            ("/authenticator-enrollments", self.enrollments_by_user),
            ("/factors", self.factors_by_user),
        ):
            if path.startswith("/api/v1/users/") and path.endswith(suffix):
                user_id = path.removeprefix("/api/v1/users/").removesuffix(suffix)
                return httpx.Response(200, json=data.get(user_id, []))
        return httpx.Response(404, json={"errorCode": "E0000007", "errorSummary": "Not found"})

    def add_user(
        self,
        user_id: str,
        login: str,
        *,
        status: str = "ACTIVE",
        groups: tuple[str, ...] = ("Everyone",),
        enrollments: tuple[str, ...] = ("okta_password",),
        factors: tuple[str, ...] = (),
    ) -> None:
        """Add a user shaped like the recorded fixtures."""
        self.users.append({"id": user_id, "status": status, "profile": {"login": login}})
        self.groups_by_user[user_id] = [
            {"id": f"00g{name}", "profile": {"name": name}} for name in groups
        ]
        self.enrollments_by_user[user_id] = [
            {"key": key, "type": "x", "name": key, "status": "ACTIVE"} for key in enrollments
        ]
        self.factors_by_user[user_id] = [
            {"factorType": ft, "provider": "OKTA", "status": "ACTIVE"} for ft in factors
        ]


def _oauth_error(
    status: int, error: str, description: str, headers: dict[str, str] | None = None
) -> httpx.Response:
    return httpx.Response(
        status, json={"error": error, "error_description": description}, headers=headers
    )
