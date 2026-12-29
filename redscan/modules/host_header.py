"""Host header injection detection (cache poisoning / password-reset poisoning).

Sends a spoofed Host (and X-Forwarded-Host) and checks whether the attacker
host is reflected into the response body or a redirect Location, which lets an
attacker influence absolute URLs the app generates.
"""

from __future__ import annotations

import asyncio
from urllib.parse import urlparse

from ..core.findings import Confidence, Finding, Severity
from ..core.session import ScanContext
from .base import BaseModule, register

REFERENCES = [
    "https://portswigger.net/web-security/host-header",
    "https://cwe.mitre.org/data/definitions/644.html",
]
REMEDIATION = (
    "Validate the Host header against an allow-list of expected domains, and build absolute "
    "URLs from a configured canonical host rather than from the request Host/X-Forwarded-Host."
)

WITNESS = "evil.redscan-witness.example"


@register
class HostHeaderInjection(BaseModule):
    name = "host-header"
    title = "Host Header Injection"
    needs_injection_points = False

    async def run(self, ctx: ScanContext) -> None:
        targets = ctx.pages or list(ctx.config.targets)
        seen: set[str] = set()
        unique: list[str] = []
        for url in targets:
            key = urlparse(url).netloc
            if key not in seen:
                seen.add(key)
                unique.append(url)

        sem = asyncio.Semaphore(max(1, ctx.config.concurrency))

        async def guarded(url: str) -> None:
            async with sem:
                await self._check(ctx, url)

        await asyncio.gather(*(guarded(u) for u in unique))

    async def _check(self, ctx: ScanContext, url: str) -> None:
        for kind, headers in (
            ("Host", {"Host": WITNESS}),
            ("X-Forwarded-Host", {"X-Forwarded-Host": WITNESS}),
        ):
            resp = await ctx.client.get(url, headers=headers, follow_redirects=False)
            if not resp.ok:
                continue
            location = resp.headers.get("location", "")
            in_location = WITNESS in location
            in_body = WITNESS in resp.text
            if in_location or in_body:
                where = "redirect Location" if in_location else "response body"
                sev = Severity.MEDIUM if in_location else Severity.LOW
                ctx.add_finding(
                    Finding(
                        module=self.name,
                        name=f"Host header injection ({kind} reflected in {where})",
                        severity=sev,
                        confidence=Confidence.FIRM,
                        url=url,
                        method="GET",
                        payload=f"{kind}: {WITNESS}",
                        evidence=(f"Location: {location[:160]}" if in_location
                                  else f"{WITNESS} reflected in body"),
                        description=(
                            f"The app reflects an attacker-controlled {kind} header into the "
                            f"{where}, enabling web-cache poisoning or password-reset link "
                            "poisoning."
                        ),
                        remediation=REMEDIATION,
                        references=REFERENCES,
                    )
                )
                return
