"""Async HTTP client wrapper with concurrency control, throttling and timing.

All network traffic in redscan goes through HttpClient so that scope,
rate-limiting and instrumentation are enforced in exactly one place.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

import httpx


@dataclass
class Response:
    """Lightweight, timed view over an httpx.Response plus the request that made it."""

    url: str
    method: str
    status: int
    headers: httpx.Headers
    text: str
    elapsed: float  # seconds, wall-clock including transfer
    request_headers: dict[str, str] = field(default_factory=dict)
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def length(self) -> int:
        return len(self.text)


class HttpClient:
    """Throttled async HTTP client.

    Parameters
    ----------
    concurrency:   max in-flight requests.
    delay:         minimum delay (seconds) enforced between request *starts*.
    timeout:       per-request timeout in seconds.
    retries:       retries on transport errors (not on HTTP status codes).
    """

    def __init__(
        self,
        *,
        concurrency: int = 10,
        delay: float = 0.0,
        timeout: float = 15.0,
        retries: int = 1,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        proxy: str | None = None,
        verify_tls: bool = True,
        follow_redirects: bool = False,
        user_agent: str = "redscan/0.1 (+authorized-security-testing)",
    ) -> None:
        self._sem = asyncio.Semaphore(concurrency)
        self._delay = delay
        self._retries = retries
        self._last_start = 0.0
        self._lock = asyncio.Lock()
        self.request_count = 0

        default_headers = {"User-Agent": user_agent}
        if headers:
            default_headers.update(headers)

        self._client = httpx.AsyncClient(
            timeout=timeout,
            headers=default_headers,
            cookies=cookies,
            proxy=proxy,
            verify=verify_tls,
            follow_redirects=follow_redirects,
            http2=True,
            limits=httpx.Limits(max_connections=concurrency * 2),
        )

    async def _throttle(self) -> None:
        if self._delay <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            wait = self._last_start + self._delay - now
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_start = time.monotonic()

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        json_body: Any | None = None,
        headers: dict[str, str] | None = None,
        follow_redirects: bool | None = None,
    ) -> Response:
        method = method.upper()
        attempt = 0
        async with self._sem:
            while True:
                await self._throttle()
                self.request_count += 1
                start = time.perf_counter()
                try:
                    resp = await self._client.request(
                        method,
                        url,
                        params=params,
                        data=data,
                        json=json_body,
                        headers=headers,
                        follow_redirects=follow_redirects
                        if follow_redirects is not None
                        else self._client.follow_redirects,
                    )
                    elapsed = time.perf_counter() - start
                    return Response(
                        url=str(resp.request.url),
                        method=method,
                        status=resp.status_code,
                        headers=resp.headers,
                        text=resp.text,
                        elapsed=elapsed,
                        request_headers=dict(resp.request.headers),
                    )
                except (httpx.TransportError, httpx.InvalidURL) as exc:
                    attempt += 1
                    if attempt > self._retries:
                        elapsed = time.perf_counter() - start
                        return Response(
                            url=url,
                            method=method,
                            status=0,
                            headers=httpx.Headers(),
                            text="",
                            elapsed=elapsed,
                            error=f"{type(exc).__name__}: {exc}",
                        )
                    await asyncio.sleep(0.5 * attempt)

    async def get(self, url: str, **kwargs: Any) -> Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> Response:
        return await self.request("POST", url, **kwargs)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> HttpClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()
