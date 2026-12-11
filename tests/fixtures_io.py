"""Read recorded, sanitized Okta responses from tests/fixtures/."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).parent / "fixtures"


def body(fixture: str, path_suffix: str) -> Any:
    """The response body of the first recorded request whose URL path ends with path_suffix."""
    for exchange in json.loads((FIXTURES / f"{fixture}.json").read_text()):
        path = exchange["url"].split("?", 1)[0]
        if path.endswith(path_suffix):
            return exchange["body"]
    raise KeyError(f"{fixture}: no recorded request ending in {path_suffix}")


def replay_transport(fixture: str) -> Any:
    """A transport that answers exactly the recorded requests (matched on full URL)."""
    import httpx

    recorded = {
        exchange["url"]: exchange
        for exchange in json.loads((FIXTURES / f"{fixture}.json").read_text())
    }

    def handle(request: httpx.Request) -> httpx.Response:
        exchange = recorded.get(str(request.url))
        if exchange is None:
            raise AssertionError(f"{fixture}: no recording for {request.method} {request.url}")
        headers = [(k, v) for k, values in exchange["headers"].items() for v in values]
        return httpx.Response(exchange["status"], json=exchange["body"], headers=headers)

    return httpx.MockTransport(handle)
