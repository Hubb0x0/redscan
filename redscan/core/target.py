"""Targets and injection points.

An InjectionPoint identifies a single fuzzable parameter (a query parameter
or a form/body field) together with the full surrounding request, so a module
can resend the request with just that parameter mutated.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse


@dataclass(frozen=True)
class InjectionPoint:
    base_url: str  # URL without query string
    method: str  # GET / POST
    param: str  # the parameter being fuzzed
    place: str  # "query" or "body"
    query: tuple[tuple[str, str], ...] = ()  # all query params (ordered)
    body: tuple[tuple[str, str], ...] = ()  # all body params (ordered)

    @property
    def original_value(self) -> str:
        source = self.query if self.place == "query" else self.body
        for k, v in source:
            if k == self.param:
                return v
        return ""

    def mutate(self, value: str, *, append: bool = False) -> tuple[str, dict, dict]:
        """Return (url, params, data) with this parameter set to `value`.

        append=True keeps the original value and appends the payload (useful
        for path-style payloads); otherwise the value is replaced.
        """
        def rebuild(pairs: tuple[tuple[str, str], ...]) -> dict[str, str]:
            out: dict[str, str] = {}
            for k, v in pairs:
                if k == self.param:
                    out[k] = (v + value) if append else value
                else:
                    out[k] = v
            return out

        params = rebuild(self.query)
        data = rebuild(self.body)
        if self.method.upper() == "GET":
            return self.base_url, params, {}
        # For POST we keep query params in the URL and send body separately.
        url = self.base_url
        if params:
            url = f"{self.base_url}?{urlencode(params)}"
        return url, {}, data

    def label(self) -> str:
        return f"{self.method} {self.base_url} [{self.place}:{self.param}]"


def split_url(url: str) -> tuple[str, list[tuple[str, str]]]:
    """Return (base_url_without_query, [(k, v), ...])."""
    parsed = urlparse(url)
    query = parse_qsl(parsed.query, keep_blank_values=True)
    base = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, "", ""))
    return base, query


def points_from_url(url: str) -> list[InjectionPoint]:
    """Build a GET injection point for every query parameter in `url`."""
    base, query = split_url(url)
    q = tuple(query)
    return [
        InjectionPoint(base_url=base, method="GET", param=k, place="query", query=q)
        for k, _ in query
    ]


def points_from_form(
    action_url: str, method: str, fields: dict[str, str]
) -> list[InjectionPoint]:
    """Build injection points for each field of a discovered form."""
    base, query = split_url(action_url)
    method = method.upper() if method else "GET"
    points: list[InjectionPoint] = []
    if method == "GET":
        # GET form fields become query parameters.
        merged = list(query) + list(fields.items())
        q = tuple(merged)
        for k in fields:
            points.append(
                InjectionPoint(base_url=base, method="GET", param=k, place="query", query=q)
            )
    else:
        b = tuple(fields.items())
        q = tuple(query)
        for k in fields:
            points.append(
                InjectionPoint(
                    base_url=base, method="POST", param=k, place="body", query=q, body=b
                )
            )
    return points


@dataclass
class Scope:
    """Decides whether a URL is in scope for crawling/scanning."""

    allowed_hosts: set[str] = field(default_factory=set)
    include_subdomains: bool = True

    @classmethod
    def from_seed(cls, seed_url: str, include_subdomains: bool = True) -> Scope:
        host = urlparse(seed_url).hostname or ""
        return cls(allowed_hosts={host.lower()}, include_subdomains=include_subdomains)

    def in_scope(self, url: str) -> bool:
        host = (urlparse(url).hostname or "").lower()
        if not host:
            return False
        for allowed in self.allowed_hosts:
            if host == allowed:
                return True
            if self.include_subdomains and host.endswith("." + allowed):
                return True
        return False
