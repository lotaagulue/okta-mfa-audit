"""A transport that replays a scripted sequence of responses and records requests."""

from __future__ import annotations

from collections import deque

import httpx

BASE = "https://example.okta.com"


class Scripted:
    def __init__(self, *responses: httpx.Response) -> None:
        self._responses = deque(responses)
        self.requests: list[httpx.Request] = []

    def client(self) -> httpx.Client:
        return httpx.Client(base_url=BASE, transport=httpx.MockTransport(self._handle))

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if not self._responses:
            raise AssertionError(f"unexpected extra request: {request.method} {request.url}")
        return self._responses.popleft()


class FakeSleep:
    def __init__(self) -> None:
        self.calls: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.calls.append(seconds)


def page(
    items: list[dict[str, object]], next_url: str | None = None, **headers: str
) -> httpx.Response:
    links = [f'<{BASE}/api/v1/users?limit=2>; rel="self"']
    if next_url:
        links.append(f'<{next_url}>; rel="next"')
    # Okta sends one Link header per relation.
    header_list = [("link", link) for link in links] + list(headers.items())
    return httpx.Response(200, json=items, headers=header_list)
