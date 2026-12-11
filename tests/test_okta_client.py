from __future__ import annotations

import httpx
import pytest

from okta_mfa_audit.okta_client import OktaAPIError, OktaClient, OktaRateLimitError
from tests.scripted import BASE, FakeSleep, Scripted, page


def make(script: Scripted, sleep: FakeSleep | None = None) -> OktaClient:
    return OktaClient(script.client(), sleep=sleep or FakeSleep())


def test_get_paged_follows_next_links_verbatim_until_none() -> None:
    page2 = f"{BASE}/api/v1/users?after=00uB&limit=2"
    page3 = f"{BASE}/api/v1/users?after=00uD&limit=2"
    script = Scripted(
        page([{"id": "00uA"}, {"id": "00uB"}], next_url=page2),
        page([{"id": "00uC"}, {"id": "00uD"}], next_url=page3),
        page([{"id": "00uE"}]),
    )

    ids = [u["id"] for u in make(script).get_paged("/api/v1/users", params={"limit": "2"})]

    assert ids == ["00uA", "00uB", "00uC", "00uD", "00uE"]
    assert [str(r.url) for r in script.requests] == [
        f"{BASE}/api/v1/users?limit=2",
        page2,
        page3,
    ]


@pytest.mark.parametrize(
    "evil_next",
    [
        "https://attacker.example/api/v1/users?after=x",
        "http://example.okta.com/api/v1/users?after=x",  # downgrade to plain http
        "https://example.okta.com.attacker.example/api/v1/users",
    ],
)
def test_next_link_to_another_origin_is_refused(evil_next: str) -> None:
    script = Scripted(page([{"id": "00uA"}], next_url=evil_next))

    with pytest.raises(OktaAPIError, match="different origin"):
        list(make(script).get_paged("/api/v1/users"))
    assert len(script.requests) == 1, "the token must never be sent to the other origin"


def test_error_response_raises_with_okta_fields_only() -> None:
    script = Scripted(
        httpx.Response(
            403,
            json={
                "errorCode": "E0000006",
                "errorSummary": "You do not have permission to perform the requested action",
                "errorId": "oaeTESTERRORID",
                "errorCauses": [{"errorSummary": "user person@example.com"}],
            },
        )
    )

    with pytest.raises(OktaAPIError) as exc:
        make(script).get("/api/v1/users/00uA")

    err = exc.value
    assert err.status == 403
    assert err.error_code == "E0000006"
    assert err.error_id == "oaeTESTERRORID"
    assert "E0000006" in str(err)
    assert "GET /api/v1/users/00uA" in str(err)
    assert "person@example.com" not in str(err)


def test_non_json_error_still_reports_status() -> None:
    script = Scripted(httpx.Response(404, text="<html>not found</html>"))
    with pytest.raises(OktaAPIError, match="404") as exc:
        make(script).get("/api/v1/nope")
    assert exc.value.error_code is None


def test_get_returns_parsed_json() -> None:
    script = Scripted(httpx.Response(200, json={"id": "00uA", "status": "ACTIVE"}))
    assert make(script).get("/api/v1/users/00uA") == {"id": "00uA", "status": "ACTIVE"}


SERVER_NOW = 1_700_000_000  # the server's clock, per its Date header
SERVER_DATE = "Tue, 14 Nov 2023 22:13:20 GMT"  # == SERVER_NOW


def limited(reset_in: int, **extra: str) -> httpx.Response:
    return httpx.Response(
        429,
        json={"errorCode": "E0000047", "errorSummary": "API call exceeded rate limit"},
        headers={
            "Date": SERVER_DATE,
            "X-Rate-Limit-Limit": "100",
            "X-Rate-Limit-Remaining": "0",
            "X-Rate-Limit-Reset": str(SERVER_NOW + reset_in),
            **extra,
        },
    )


def make_with(script: Scripted, sleep: FakeSleep) -> OktaClient:
    return OktaClient(script.client(), sleep=sleep, jitter=lambda: 0.25, max_retries=3)


def test_429_waits_until_reset_measured_on_the_server_clock_then_retries() -> None:
    sleep = FakeSleep()
    script = Scripted(limited(reset_in=7), httpx.Response(200, json={"ok": True}))
    # No local clock is consulted at all: the wait comes from the server's Date.
    client = make_with(script, sleep)

    assert client.get("/api/v1/users/00uA") == {"ok": True}
    assert sleep.calls == [7.25]
    assert len(script.requests) == 2


def test_429_without_usable_headers_backs_off_exponentially() -> None:
    sleep = FakeSleep()
    bare = httpx.Response(429, json={"errorCode": "E0000047"})
    script = Scripted(bare, bare, httpx.Response(200, json=[]))

    make_with(script, sleep).get("/api/v1/users")

    assert sleep.calls == [1.25, 2.25]


def test_rate_limit_gives_up_after_max_retries() -> None:
    sleep = FakeSleep()
    script = Scripted(*(limited(reset_in=1) for _ in range(4)))

    with pytest.raises(OktaRateLimitError, match="E0000047"):
        make_with(script, sleep).get("/api/v1/users")
    assert len(script.requests) == 4, "1 attempt + 3 retries"


def test_wait_is_capped_even_if_reset_is_far_away() -> None:
    sleep = FakeSleep()
    script = Scripted(limited(reset_in=3600), httpx.Response(200, json=[]))
    make_with(script, sleep).get("/api/v1/users")
    assert sleep.calls == [60.25]


def test_exhausted_window_pauses_before_the_next_request() -> None:
    sleep = FakeSleep()
    exhausted = page(
        [{"id": "00uA"}],
        next_url=f"{BASE}/api/v1/users?after=00uA",
        **{
            "Date": SERVER_DATE,
            "X-Rate-Limit-Remaining": "0",
            "X-Rate-Limit-Reset": str(SERVER_NOW + 5),
        },
    )
    script = Scripted(exhausted, page([{"id": "00uB"}]))

    ids = [u["id"] for u in make_with(script, sleep).get_paged("/api/v1/users")]

    assert ids == ["00uA", "00uB"]
    assert sleep.calls == [5.25], "waited proactively instead of provoking a 429"


@pytest.mark.parametrize("status", [502, 503, 504])
def test_transient_server_errors_are_retried(status: int) -> None:
    sleep = FakeSleep()
    script = Scripted(httpx.Response(status), httpx.Response(200, json=[]))
    make_with(script, sleep).get("/api/v1/users")
    assert sleep.calls == [1.25]


def test_other_errors_are_not_retried() -> None:
    script = Scripted(httpx.Response(500, json={"errorCode": "E0000009"}))
    with pytest.raises(OktaAPIError, match="500"):
        make_with(script, FakeSleep()).get("/api/v1/users")
    assert len(script.requests) == 1


def test_writes_send_json_and_return_the_parsed_body() -> None:
    script = Scripted(
        httpx.Response(200, json={"id": "00uNEW"}), httpx.Response(204), httpx.Response(204)
    )
    client = make(script)

    assert client.post("/api/v1/users", json={"profile": {}}, params={"activate": "true"}) == {
        "id": "00uNEW"
    }
    assert client.put("/api/v1/groups/00g1/users/00u1") is None
    assert client.delete("/api/v1/users/00u1") is None

    post, put, delete = script.requests
    assert (post.method, post.url.params["activate"]) == ("POST", "true")
    assert post.headers["Content-Type"] == "application/json"
    assert (put.method, delete.method) == ("PUT", "DELETE")


def test_writes_retry_on_429_because_okta_did_not_apply_them() -> None:
    sleep = FakeSleep()
    script = Scripted(limited(reset_in=2), httpx.Response(200, json={"id": "00uNEW"}))
    assert make_with(script, sleep).post("/api/v1/users", json={}) == {"id": "00uNEW"}
    assert len(script.requests) == 2


def test_writes_are_not_retried_on_5xx_because_they_may_have_been_applied() -> None:
    script = Scripted(httpx.Response(503))
    with pytest.raises(OktaAPIError, match="503"):
        make_with(script, FakeSleep()).post("/api/v1/users", json={})
    assert len(script.requests) == 1


def test_error_causes_are_kept_separately_and_not_in_the_message() -> None:
    script = Scripted(
        httpx.Response(
            400,
            json={
                "errorCode": "E0000001",
                "errorSummary": "Api validation failed: factorEnrollRequest",
                "errorCauses": [{"errorSummary": "phoneNumber: invalid"}, {"other": 1}],
            },
        )
    )
    with pytest.raises(OktaAPIError) as exc:
        make(script).post("/api/v1/users/00u1/factors", json={})
    assert exc.value.causes == ("phoneNumber: invalid",)
    assert "phoneNumber: invalid" not in str(exc.value)
