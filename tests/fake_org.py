"""A stateful in-memory Okta org for seeder tests (users, groups, factors).

Implements just the endpoints the seeder and the audit use, with Okta's
documented behaviour: activate=true auto-activates only sms/call/email,
Google TOTP needs a valid passCode, users must be deactivated before delete.
Authentication is out of scope here (covered by test_auth.py).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import itertools
import json
import re
import struct
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

BASE = "https://integrator-0000000.okta.com"
AUTO_ACTIVATE = {"sms", "call", "email"}
ENROLLMENT_KEY = {
    "sms": "phone_number",
    "call": "phone_number",
    "email": "okta_email",
    "token:software:totp": "google_otp",
}


def reference_totp(secret: str, at: float) -> str:
    """Independent RFC 6238 check (kept separate from the code under test)."""
    key = base64.b32decode(secret)
    mac = hmac.new(key, struct.pack(">Q", int(at) // 30), "sha1").digest()
    o = mac[19] & 15
    return f"{(int.from_bytes(mac[o : o + 4], 'big') & 0x7FFFFFFF) % 1_000_000:06d}"


@dataclass
class FakeOrg:
    now: float = field(default_factory=time.time)
    # Free orgs: profile emails must be on the org creator's email domain.
    creator_email_domain: str = "creator.example.net"
    # Identity Engine auto-enrolls the Email authenticator (ACTIVE) when an
    # activated user has a primary email. Observed live; enrolling it again
    # through /factors then fails with 404 E0000007 naming the existing factor.
    auto_enroll_email: bool = True
    email_enrollments: dict[str, str] = field(default_factory=dict)  # user id -> enrollment id
    authenticators: list[dict[str, Any]] = field(
        default_factory=lambda: [
            {"id": "autPASSWORD", "key": "okta_password", "status": "ACTIVE", "settings": {}},
            {
                "id": "autEMAIL",
                "key": "okta_email",
                "status": "ACTIVE",
                "settings": {"allowedFor": "any"},
            },
            {
                "id": "autPHONE",
                "key": "phone_number",
                "status": "ACTIVE",
                "settings": {"allowedFor": "any"},
            },
            {"id": "autGOOGLE", "key": "google_otp", "status": "ACTIVE"},
            {"id": "autWEBAUTHN", "key": "webauthn", "status": "ACTIVE"},
        ]
    )
    users: dict[str, dict[str, Any]] = field(default_factory=dict)
    passwords: dict[str, str] = field(default_factory=dict)
    groups: dict[str, dict[str, Any]] = field(default_factory=dict)
    members: dict[str, set[str]] = field(default_factory=dict)
    factors: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    secrets: dict[str, str] = field(default_factory=dict)
    requests: list[httpx.Request] = field(default_factory=list)
    _ids: itertools.count[int] = field(default_factory=lambda: itertools.count(1))

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def client(self) -> httpx.Client:
        return httpx.Client(base_url=BASE, transport=self.transport())

    @property
    def writes(self) -> list[httpx.Request]:
        return [r for r in self.requests if r.method != "GET"]

    def add_user(self, login: str, status: str = "ACTIVE") -> str:
        uid = self._new_id("00u")
        self.users[uid] = {"id": uid, "status": status, "profile": {"login": login, "email": login}}
        self.factors[uid] = []
        return uid

    def by_login(self, login: str) -> dict[str, Any]:
        return next(u for u in self.users.values() if u["profile"]["login"] == login)

    def group_names(self, uid: str) -> set[str]:
        return {self.groups[g]["profile"]["name"] for g, m in self.members.items() if uid in m}

    # ------------------------------------------------------------------ routing

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path, m = request.url.path, request.method
        body = json.loads(request.content) if request.content else None
        routes: list[tuple[str, str, Any]] = [
            ("GET", r"/api/v1/users", self._list_users),
            ("POST", r"/api/v1/users", self._create_user),
            ("GET", r"/api/v1/users/([^/]+)", self._get_user),
            ("DELETE", r"/api/v1/users/([^/]+)", self._delete_user),
            ("POST", r"/api/v1/users/([^/]+)/lifecycle/(suspend|deactivate)", self._lifecycle),
            ("GET", r"/api/v1/users/([^/]+)/groups", self._user_groups),
            ("GET", r"/api/v1/users/([^/]+)/factors", self._list_factors),
            ("POST", r"/api/v1/users/([^/]+)/factors", self._enroll),
            ("POST", r"/api/v1/users/([^/]+)/factors/([^/]+)/lifecycle/activate", self._activate),
            ("GET", r"/api/v1/users/([^/]+)/authenticator-enrollments", self._enrollments),
            (
                "DELETE",
                r"/api/v1/users/([^/]+)/authenticator-enrollments/([^/]+)",
                self._delete_enrollment,
            ),
            ("POST", r"/api/v1/users/([^/]+)/authenticator-enrollments/phone", self._enroll_phone),
            ("GET", r"/api/v1/authenticators", self._list_authenticators),
            ("GET", r"/api/v1/groups", self._list_groups),
            ("POST", r"/api/v1/groups", self._create_group),
            ("DELETE", r"/api/v1/groups/([^/]+)", self._delete_group),
            ("PUT", r"/api/v1/groups/([^/]+)/users/([^/]+)", self._add_member),
        ]
        for method, pattern, handler in routes:
            match = re.fullmatch(pattern, path)
            if method == m and match:
                result: httpx.Response = handler(request, body, *match.groups())
                return result
        return _error(404, "E0000007", f"Not found: {m} {path}")

    def _new_id(self, prefix: str) -> str:
        return f"{prefix}{next(self._ids):017d}"

    def _user(self, id_or_login: str) -> dict[str, Any] | None:
        return self.users.get(id_or_login) or next(
            (u for u in self.users.values() if u["profile"]["login"] == id_or_login), None
        )

    # ------------------------------------------------------------------ users

    def _list_users(self, request: httpx.Request, _: Any) -> httpx.Response:
        users = [u for u in self.users.values() if u["status"] != "DEPROVISIONED"]
        search = request.url.params.get("search")
        if search:
            prefix = re.fullmatch(r'profile\.login sw "([^"]+)"', search)
            assert prefix, f"unsupported search: {search}"
            users = [u for u in self.users.values() if u["profile"]["login"].startswith(prefix[1])]
        return httpx.Response(200, json=users)

    def _create_user(self, request: httpx.Request, body: Any) -> httpx.Response:
        login = body["profile"]["login"]
        for field_name in ("email", "secondEmail"):
            address = body["profile"].get(field_name)
            if address and not address.endswith(f"@{self.creator_email_domain}"):
                return _error(
                    400,
                    "E0000001",
                    "Api validation failed: In a free org, the email and secondary email "
                    "domain must match the email domain of the org creator.",
                )
        if self._user(login):
            return _error(400, "E0000001", "login: An object with this field already exists")
        activate = request.url.params.get("activate") != "false"
        uid = self.add_user(login, status="ACTIVE" if activate else "STAGED")
        self.users[uid]["profile"] = dict(body["profile"])
        password = body.get("credentials", {}).get("password", {}).get("value")
        if password:
            self.passwords[uid] = password
        if activate and self.auto_enroll_email and body["profile"].get("email"):
            self.email_enrollments[uid] = self._new_id("emf")
        return httpx.Response(200, json=self.users[uid])

    def _get_user(self, _r: httpx.Request, _b: Any, id_or_login: str) -> httpx.Response:
        user = self._user(id_or_login)
        return httpx.Response(200, json=user) if user else _error(404, "E0000007", "Not found")

    def _lifecycle(self, _r: httpx.Request, _b: Any, uid: str, action: str) -> httpx.Response:
        user = self.users[uid]
        if action == "suspend":
            if user["status"] != "ACTIVE":
                return _error(400, "E0000001", "only ACTIVE users can be suspended")
            user["status"] = "SUSPENDED"
        else:
            user["status"] = "DEPROVISIONED"
        return httpx.Response(200, json={})

    def _delete_user(self, _r: httpx.Request, _b: Any, uid: str) -> httpx.Response:
        if self.users[uid]["status"] != "DEPROVISIONED":
            return _error(403, "E0000001", "deactivate the user before deleting")
        del self.users[uid]
        return httpx.Response(204)

    # ------------------------------------------------------------------ groups

    def _list_groups(self, request: httpx.Request, _: Any) -> httpx.Response:
        groups = list(self.groups.values())
        search = request.url.params.get("search")
        if search:
            name = re.fullmatch(r'profile\.name eq "([^"]+)"', search)
            assert name, f"unsupported search: {search}"
            groups = [g for g in groups if g["profile"]["name"] == name[1]]
        return httpx.Response(200, json=groups)

    def _create_group(self, _r: httpx.Request, body: Any) -> httpx.Response:
        gid = self._new_id("00g")
        self.groups[gid] = {"id": gid, "type": "OKTA_GROUP", "profile": dict(body["profile"])}
        self.members[gid] = set()
        return httpx.Response(200, json=self.groups[gid])

    def _delete_group(self, _r: httpx.Request, _b: Any, gid: str) -> httpx.Response:
        del self.groups[gid]
        self.members.pop(gid, None)
        return httpx.Response(204)

    def _add_member(self, _r: httpx.Request, _b: Any, gid: str, uid: str) -> httpx.Response:
        self.members[gid].add(uid)
        return httpx.Response(204)

    def _user_groups(self, _r: httpx.Request, _b: Any, uid: str) -> httpx.Response:
        return httpx.Response(
            200, json=[self.groups[g] for g, m in self.members.items() if uid in m]
        )

    # ------------------------------------------------------------------ factors

    def _list_authenticators(self, _r: httpx.Request, _b: Any) -> httpx.Response:
        return httpx.Response(200, json=self.authenticators)

    def _enroll_phone(self, _r: httpx.Request, body: Any, uid: str) -> httpx.Response:
        phone = next(a for a in self.authenticators if a["key"] == "phone_number")
        if phone["status"] != "ACTIVE":  # observed live
            return _error(
                404, "E0000007", f"Not found: Resource not found: {phone['id']} (Authenticator)"
            )
        if body.get("authenticatorId") != phone["id"] or not body.get("profile", {}).get(
            "phoneNumber"
        ):
            return _error(400, "E0000001", "Api validation failed: authenticatorEnrollment")
        fid = self._new_id("mbl")
        factor = {
            "id": fid,
            "factorType": "sms",
            "provider": "OKTA",
            "status": "ACTIVE",
            "profile": {"phoneNumber": body["profile"]["phoneNumber"]},
        }
        self.factors[uid].append(factor)
        return httpx.Response(200, json={"id": fid, "key": "phone_number", "status": "ACTIVE"})

    def _enroll(self, request: httpx.Request, body: Any, uid: str) -> httpx.Response:
        factor_type = body["factorType"]
        if factor_type in {"sms", "call"}:
            # Observed live in an Identity Engine org.
            return _error(400, "E0000001", "Api validation failed: factorEnrollRequest")
        if factor_type == "email":
            if uid in self.email_enrollments:
                existing = self.email_enrollments[uid]
                return _error(
                    404, "E0000007", f"Not found: Resource not found: {existing} (UserFactor)"
                )
            if request.url.params.get("activate") != "true":
                return _error(400, "E0000001", "seeder should auto-activate email")
            self.email_enrollments[uid] = self._new_id("emf")
            self.factors[uid].append(
                {"id": "_email_profile", "profile": dict(body.get("profile", {}))}
            )
            return httpx.Response(200, json={"id": self.email_enrollments[uid], "status": "ACTIVE"})
        fid = self._new_id("fac")
        factor: dict[str, Any] = {
            "id": fid,
            "factorType": factor_type,
            "provider": body.get("provider"),
            "profile": dict(body.get("profile", {})),
        }
        activate = request.url.params.get("activate") == "true"
        if activate and factor_type not in AUTO_ACTIVATE:
            return _error(400, "E0000001", f"{factor_type} cannot be auto-activated")
        factor["status"] = "ACTIVE" if activate else "PENDING_ACTIVATION"
        response = dict(factor)
        if factor_type == "token:software:totp":
            secret = base64.b32encode(hashlib.sha256(fid.encode()).digest()[:10]).decode()
            self.secrets[fid] = secret
            response["_embedded"] = {"activation": {"sharedSecret": secret, "timeStep": 30}}
        self.factors[uid].append(factor)
        return httpx.Response(200, json=response)

    def _activate(self, _r: httpx.Request, body: Any, uid: str, fid: str) -> httpx.Response:
        factor = next(f for f in self.factors[uid] if f["id"] == fid)
        # Like Okta, accept the previous, current and next 30-second window.
        valid = {reference_totp(self.secrets[fid], self.now + d) for d in (-30, 0, 30)}
        if body.get("passCode") not in valid:
            return _error(403, "E0000068", "Invalid Passcode/Answer")
        factor["status"] = "ACTIVE"
        return httpx.Response(200, json=factor)

    def real_factors(self, uid: str) -> list[dict[str, Any]]:
        return [f for f in self.factors[uid] if f["id"] != "_email_profile"]

    def enrolled_email_profile(self, uid: str) -> dict[str, Any] | None:
        return next((f["profile"] for f in self.factors[uid] if f["id"] == "_email_profile"), None)

    def _list_factors(self, _r: httpx.Request, _b: Any, uid: str) -> httpx.Response:
        # Like the live org, /factors does not list the email authenticator.
        return httpx.Response(200, json=self.real_factors(uid))

    def _enrollments(self, _r: httpx.Request, _b: Any, uid: str) -> httpx.Response:
        enrollments = []
        if uid in self.passwords:
            enrollments.append(
                {
                    "id": f"lae{uid[3:]}",
                    "key": "okta_password",
                    "type": "password",
                    "status": "ACTIVE",
                }
            )
        if uid in self.email_enrollments:
            enrollments.append(
                {
                    "id": self.email_enrollments[uid],
                    "key": "okta_email",
                    "type": "email",
                    "status": "ACTIVE",
                }
            )
        for f in self.real_factors(uid):
            key = ENROLLMENT_KEY[f["factorType"]]
            enrollments.append(
                {"id": f["id"], "key": key, "type": "x", "name": key, "status": f["status"]}
            )
        return httpx.Response(200, json=enrollments)

    def _delete_enrollment(self, _r: httpx.Request, _b: Any, uid: str, eid: str) -> httpx.Response:
        if self.email_enrollments.get(uid) == eid:
            del self.email_enrollments[uid]
            return httpx.Response(204)
        return _error(404, "E0000007", "Not found")


def _error(status: int, code: str, summary: str) -> httpx.Response:
    return httpx.Response(status, json={"errorCode": code, "errorSummary": summary})
