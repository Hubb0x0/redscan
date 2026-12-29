"""CRLF injection / HTTP response splitting detection.

Injects encoded CR/LF sequences followed by a sentinel header. If the server
reflects the value into the response head unsanitized, the sentinel appears as
a *real* response header — confirming header injection.
"""

from __future__ import annotations

import secrets

from ..core.findings import Confidence, Finding, Severity
from ..core.session import ScanContext
from ..core.target import InjectionPoint
from .base import BaseModule, register

REFERENCES = [
    "https://owasp.org/www-community/attacks/HTTP_Response_Splitting",
    "https://cwe.mitre.org/data/definitions/113.html",
]
REMEDIATION = (
    "Strip or reject CR (%0d) and LF (%0a) from any user input used in response headers, "
    "redirects or cookies. Use framework APIs that encode header values."
)

INJECTED_HEADER = "X-Redscan-Inj"

# {m} is the sentinel marker. Several CR/LF encodings to defeat naive filters.
PAYLOAD_TEMPLATES = [
    "%0d%0a{h}: {m}",
    "%0a{h}: {m}",
    "%0d%0a%0d%0a{h}: {m}",
    "%E5%98%8A%E5%98%8D{h}: {m}",  # unicode CR/LF overlong trick
    "\r\n{h}: {m}",
]


@register
class CrlfInjection(BaseModule):
    name = "crlf"
    title = "CRLF Injection / HTTP Response Splitting"

    async def check_point(self, ctx: ScanContext, point: InjectionPoint) -> None:
        marker = secrets.token_hex(5)
        for template in PAYLOAD_TEMPLATES:
            payload = template.format(h=INJECTED_HEADER, m=marker)
            url, params, data = point.mutate(payload, append=True)
            resp = await ctx.client.request(
                point.method, url, params=params or None, data=data or None,
                follow_redirects=False,
            )
            if not resp.ok:
                continue
            got = resp.headers.get(INJECTED_HEADER.lower(), "")
            if got.strip() == marker:
                ctx.add_finding(
                    Finding(
                        module=self.name,
                        name="CRLF injection (HTTP response splitting)",
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        url=point.base_url,
                        parameter=point.param,
                        method=point.method,
                        payload=payload,
                        evidence=f"Injected response header {INJECTED_HEADER}: {marker}",
                        description=(
                            f"Input to {point.param!r} is written into the response head without "
                            "CR/LF sanitisation, allowing header injection / response splitting "
                            "(cookie setting, cache poisoning, XSS via injected headers)."
                        ),
                        remediation=REMEDIATION,
                        references=REFERENCES,
                    )
                )
                return
