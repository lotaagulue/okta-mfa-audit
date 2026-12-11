"""Thin client over the Okta management API: pagination, rate limits, errors.

Wraps an authenticated ``httpx.Client`` (see ``auth.OktaAuth``).
"""

from __future__ import annotations

import random
import time
from collections.abc import Callable, Iterator, Mapping
from email.utils import parsedate_to_datetime
from typing import Any

import httpx

MAX_WAIT_SECONDS = 60.0  # Okta rate-limit windows are one minute
RETRYABLE_STATUSES = frozenset({429, 502, 503, 504})
# A 429 means Okta rejected the request, so any method may retry. A 5xx on a
# write may already have been applied, so only reads retry those.
RETRYABLE_WRITE_STATUSES = frozenset({429})


class OktaAPIError(Exception):
    """Okta returned an error. Carries Okta's error fields, never the response body."""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        error_code: str | None = None,
        error_id: str | None = None,
        causes: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message)
        self.status = status
        self.error_code = error_code
        self.error_id = error_id
        # Okta's errorCauses summaries. Kept out of the message because they can
        # quote submitted values; callers decide whether they are safe to show.
        self.causes = causes


class OktaRateLimitError(OktaAPIError):
    """Still rate limited after the maximum number of retries."""


def _default_jitter() -> float:
    return random.uniform(0.0, 1.0)  # noqa: S311 - spreading retries, not cryptography


class OktaClient:
    def __init__(
        self,
        client: httpx.Client,
        *,
        sleep: Callable[[float], None] = time.sleep,
        jitter: Callable[[], float] = _default_jitter,
        max_retries: int = 5,
    ) -> None:
        self._client = client
        self._sleep = sleep
        self._jitter = jitter
        self._max_retries = max_retries
        self._pending_wait = 0.0

    def get(self, path: str, params: Mapping[str, str] | None = None) -> Any:
        return self._request(path, params).json()

    def post(self, path: str, *, json: Any = None, params: Mapping[str, str] | None = None) -> Any:
        return _body(self._request(path, params, method="POST", json=json))

    def put(self, path: str, *, json: Any = None) -> Any:
        return _body(self._request(path, None, method="PUT", json=json))

    def delete(self, path: str) -> Any:
        return _body(self._request(path, None, method="DELETE"))

    def get_paged(
        self, path: str, params: Mapping[str, str] | None = None
    ) -> Iterator[dict[str, Any]]:
        response = self._request(path, params)
        while True:
            yield from response.json()
            next_url = response.links.get("next", {}).get("url")
            if not next_url:
                return
            self._check_same_origin(response.request.url, httpx.URL(next_url))
            # Follow Okta's cursor URL verbatim; never rebuild it.
            response = self._request(next_url, None)

    def _request(
        self,
        url: str,
        params: Mapping[str, str] | None,
        *,
        method: str = "GET",
        json: Any = None,
    ) -> httpx.Response:
        if self._pending_wait:
            self._sleep(self._pending_wait)
            self._pending_wait = 0.0
        retryable = RETRYABLE_STATUSES if method == "GET" else RETRYABLE_WRITE_STATUSES
        for attempt in range(self._max_retries + 1):
            response = self._client.request(method, url, params=params, json=json)
            if response.is_success:
                if response.headers.get("X-Rate-Limit-Remaining") == "0":
                    # Window exhausted: wait before the next call instead of provoking a 429.
                    self._pending_wait = self._wait_for(response, attempt=0)
                return response
            if response.status_code not in retryable or attempt == self._max_retries:
                break
            self._sleep(self._wait_for(response, attempt))
        error = _api_error(response)
        if response.status_code == 429:
            raise OktaRateLimitError(
                f"{error} (gave up after {self._max_retries} retries)",
                status=error.status,
                error_code=error.error_code,
                error_id=error.error_id,
            )
        raise error

    def _wait_for(self, response: httpx.Response, attempt: int) -> float:
        wait = _seconds_until_reset(response)
        if wait is None:
            wait = 2.0**attempt
        return min(max(wait, 1.0), MAX_WAIT_SECONDS) + self._jitter()

    @staticmethod
    def _check_same_origin(current: httpx.URL, candidate: httpx.URL) -> None:
        # The auth layer attaches the access token to every request, so a
        # pagination link must never take us to another scheme, host, or port.
        if (candidate.scheme, candidate.host, candidate.port) != (
            current.scheme,
            current.host,
            current.port,
        ):
            raise OktaAPIError(
                f"refusing to follow pagination link to a different origin ({candidate.host})"
            )


def _body(response: httpx.Response) -> Any:
    return response.json() if response.content else None


def _seconds_until_reset(response: httpx.Response) -> float | None:
    """Seconds until X-Rate-Limit-Reset, measured on the server's clock (Date header)."""
    try:
        reset = float(response.headers["X-Rate-Limit-Reset"])
        server_now = parsedate_to_datetime(response.headers["Date"]).timestamp()
    except (KeyError, ValueError, TypeError):
        return None
    return reset - server_now


def _api_error(response: httpx.Response) -> OktaAPIError:
    request = response.request
    where = f"{request.method} {request.url.path}"
    try:
        body = response.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        body = {}
    code, summary, error_id = (
        _str_or_none(body.get(k)) for k in ("errorCode", "errorSummary", "errorId")
    )
    detail = f" {code}: {summary}" if code else ""
    raw_causes = body.get("errorCauses")
    causes = tuple(
        c["errorSummary"]
        for c in (raw_causes if isinstance(raw_causes, list) else [])
        if isinstance(c, dict) and isinstance(c.get("errorSummary"), str)
    )
    return OktaAPIError(
        f"{where} returned {response.status_code}{detail}",
        status=response.status_code,
        error_code=code,
        error_id=error_id,
        causes=causes,
    )


def _str_or_none(value: object) -> str | None:
    return value if isinstance(value, str) else None
