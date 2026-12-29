"""GraphQL endpoint discovery, introspection and query-batching checks."""

from __future__ import annotations

import asyncio
import json
from urllib.parse import urlparse

from ..core.findings import Confidence, Finding, Severity
from ..core.session import ScanContext
from .base import BaseModule, register

REFERENCES = [
    "https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html",
    "https://portswigger.net/web-security/graphql",
]

CANDIDATE_PATHS = [
    "graphql", "api/graphql", "v1/graphql", "graphql/console", "graphiql",
    "query", "gql", "api/gql",
]

INTROSPECTION = {
    "query": "query IntrospectionQuery { __schema { queryType { name } types { name } } }"
}
BATCH = [{"query": "{__typename}"}, {"query": "{__typename}"}]

JSON_HEADERS = {"Content-Type": "application/json"}


def _parse(text: str):
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


@register
class GraphQL(BaseModule):
    name = "graphql"
    title = "GraphQL Exposure"
    needs_injection_points = False

    async def run(self, ctx: ScanContext) -> None:
        origins: list[str] = []
        seen: set[str] = set()
        for url in (ctx.pages or list(ctx.config.targets)):
            p = urlparse(url)
            origin = f"{p.scheme}://{p.netloc}"
            if origin not in seen:
                seen.add(origin)
                origins.append(origin)

        sem = asyncio.Semaphore(max(1, ctx.config.concurrency))

        async def guarded(origin: str) -> None:
            async with sem:
                await self._check_origin(ctx, origin)

        await asyncio.gather(*(guarded(o) for o in origins))

    async def _check_origin(self, ctx: ScanContext, origin: str) -> None:
        for path in CANDIDATE_PATHS:
            endpoint = f"{origin}/{path}"
            resp = await ctx.client.request(
                "POST", endpoint, json_body=INTROSPECTION, headers=JSON_HEADERS
            )
            if not resp.ok:
                continue
            parsed = _parse(resp.text)
            if parsed is None:
                continue

            has_schema = (
                isinstance(parsed, dict)
                and isinstance(parsed.get("data"), dict)
                and parsed["data"].get("__schema")
            )
            looks_graphql = isinstance(parsed, dict) and ("data" in parsed or "errors" in parsed)
            if not (has_schema or looks_graphql):
                continue

            if has_schema:
                ctx.add_finding(
                    Finding(
                        module=self.name,
                        name="GraphQL introspection enabled",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        url=endpoint,
                        method="POST",
                        payload=INTROSPECTION["query"],
                        evidence=resp.text[:200],
                        description=(
                            "The GraphQL endpoint answers introspection queries, exposing the "
                            "full schema (types, fields, mutations) to attackers for mapping."
                        ),
                        remediation="Disable introspection in production and require auth on the "
                        "GraphQL endpoint.",
                        references=REFERENCES,
                    )
                )
            else:
                ctx.add_finding(
                    Finding(
                        module=self.name,
                        name="GraphQL endpoint exposed",
                        severity=Severity.INFO,
                        confidence=Confidence.FIRM,
                        url=endpoint,
                        method="POST",
                        evidence=resp.text[:200],
                        description="A GraphQL endpoint is reachable (introspection appears off).",
                        remediation="Ensure the endpoint requires auth and rate-limits queries.",
                        references=REFERENCES,
                    )
                )

            await self._check_batching(ctx, endpoint)
            return  # one endpoint per origin is enough

    async def _check_batching(self, ctx: ScanContext, endpoint: str) -> None:
        resp = await ctx.client.request("POST", endpoint, json_body=BATCH, headers=JSON_HEADERS)
        if not resp.ok:
            return
        parsed = _parse(resp.text)
        if isinstance(parsed, list) and len(parsed) >= 2:
            ctx.add_finding(
                Finding(
                    module=self.name,
                    name="GraphQL query batching enabled",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    url=endpoint,
                    method="POST",
                    evidence=resp.text[:160],
                    description=(
                        "The endpoint executes batched queries (array request), which can be "
                        "abused to bypass rate limits and brute-force (e.g. login/OTP)."
                    ),
                    remediation="Disable array-based batching or apply per-operation rate limits.",
                    references=REFERENCES,
                )
            )
