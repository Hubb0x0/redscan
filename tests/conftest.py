"""Shared test helpers: an in-memory fake HTTP client."""

from __future__ import annotations

import httpx

from redscan.core.http import Response
from redscan.core.session import ScanConfig, ScanContext
from redscan.core.target import Scope


class FakeClient:
    """Drop-in stand-in for HttpClient driven by a handler callback.

    handler(method, url, params, data, headers) -> dict with optional keys:
        status (int), text (str), headers (dict), elapsed (float).
    """

    def __init__(self, handler):
        self._handler = handler
        self.request_count = 0

    async def request(self, method, url, *, params=None, data=None, json_body=None,
                      headers=None, follow_redirects=None):
        self.request_count += 1
        body = data if data is not None else json_body
        result = self._handler(method, url, params or {}, body or {}, headers or {}) or {}
        return Response(
            url=url,
            method=method.upper(),
            status=result.get("status", 200),
            headers=httpx.Headers(result.get("headers", {})),
            text=result.get("text", ""),
            elapsed=result.get("elapsed", 0.01),
        )

    async def get(self, url, **kwargs):
        return await self.request("GET", url, **kwargs)

    async def post(self, url, **kwargs):
        return await self.request("POST", url, **kwargs)

    async def aclose(self):
        pass


def make_ctx(handler, targets=("https://target.test/",), **cfg_kwargs):
    config = ScanConfig(targets=list(targets), **cfg_kwargs)
    scope = Scope.from_seed(targets[0])
    return ScanContext(config, FakeClient(handler), scope)
