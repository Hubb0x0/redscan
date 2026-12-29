"""CORS misconfiguration detection by probing with crafted Origin headers."""

from __future__ import annotations

import asyncio
from urllib.parse import urlparse

from ..core.findings import Confidence, Finding, Severity
from ..core.session import ScanContext
from .base import BaseModule, register

REFERENCES = [
    "https://portswigger.net/web-security/cors",
    "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html",
]
REMEDIATION = (
    "Validate the Origin against a strict allow-list. Never reflect arbitrary origins, "
    "never combine Access-Control-Allow-Origin: * (or null) with "
    "Access-Control-Allow-Credentials: true."
)


@register
class CorsMisconfig(BaseModule):
    name = "cors"
    title = "CORS Misconfiguration"
    needs_injection_points = False

    async def run(self, ctx: ScanContext) -> None:
        # Deduplicate by origin (scheme://host:port); one probe per endpoint is enough.
        targets = ctx.pages or list(ctx.config.targets)
        seen_origins: set[str] = set()
        unique: list[str] = []
        for url in targets:
            p = urlparse(url)
            key = f"{p.scheme}://{p.netloc}{p.path}"
            if key not in seen_origins:
                seen_origins.add(key)
                unique.append(url)

        sem = asyncio.Semaphore(max(1, ctx.config.concurrency))

        async def guarded(url: str) -> None:
            async with sem:
                await self._check(ctx, url)

        await asyncio.gather(*(guarded(u) for u in unique))

    async def _check(self, ctx: ScanContext, url: str) -> None:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        evil = "https://evil.example.com"

        cases = [
            ("reflected", evil),
            ("null", "null"),
            ("subdomain-prefix", f"https://{host}.evil.example.com"),
            ("suffix", f"https://evil{host}"),
        ]

        for kind, origin in cases:
            resp = await ctx.client.get(url, headers={"Origin": origin})
            if not resp.ok:
                continue
            acao = resp.headers.get("access-control-allow-origin", "")
            acac = resp.headers.get("access-control-allow-credentials", "").lower()
            if not acao:
                continue

            reflects = acao == origin or (origin == "null" and acao == "null")
            with_creds = acac == "true"

            if reflects and with_creds:
                sev = Severity.HIGH if kind in ("reflected", "subdomain-prefix", "suffix") else Severity.MEDIUM
                if origin == "null":
                    sev = Severity.MEDIUM
                ctx.add_finding(
                    Finding(
                        module=self.name,
                        name=f"CORS: reflected Origin with credentials ({kind})",
                        severity=sev,
                        confidence=Confidence.CONFIRMED,
                        url=url,
                        method="GET",
                        evidence=(
                            f"Origin: {origin} -> "
                            f"Access-Control-Allow-Origin: {acao}; "
                            f"Access-Control-Allow-Credentials: {acac}"
                        ),
                        description=(
                            "The server reflects an untrusted Origin and allows credentials, "
                            "letting a malicious site read authenticated responses cross-origin."
                        ),
                        remediation=REMEDIATION,
                        references=REFERENCES,
                    )
                )
                return
            if acao == "*" and with_creds:
                ctx.add_finding(
                    Finding(
                        module=self.name,
                        name="CORS: wildcard origin with credentials",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.FIRM,
                        url=url,
                        method="GET",
                        evidence=f"Access-Control-Allow-Origin: * ; Access-Control-Allow-Credentials: {acac}",
                        description=(
                            "Access-Control-Allow-Origin: * combined with credentials is "
                            "invalid per spec but may be mishandled by some clients/proxies."
                        ),
                        remediation=REMEDIATION,
                        references=REFERENCES,
                    )
                )
                return
