"""Open redirect detection using an external witness host."""

from __future__ import annotations

from urllib.parse import urlparse

from ..core.findings import Confidence, Finding, Severity
from ..core.session import ScanContext
from ..core.target import InjectionPoint
from .base import BaseModule, register

REFERENCES = [
    "https://owasp.org/www-community/attacks/Unvalidated_Redirects_and_Forwards_Cheat_Sheet",
    "https://cwe.mitre.org/data/definitions/601.html",
]
REMEDIATION = (
    "Do not build redirects from user input. Use an allow-list of permitted destinations "
    "or server-side mapping keys instead of full URLs."
)

WITNESS = "redscan-witness.example"
PAYLOADS = [
    f"https://{WITNESS}/",
    f"http://{WITNESS}/",
    f"//{WITNESS}/",
    f"https:{WITNESS}",
    f"/\\{WITNESS}",
    f"https://{WITNESS}%2f%2e%2e",
]

# Parameter names commonly used for redirection (used only to prioritise/annotate).
LIKELY_PARAMS = {
    "url", "uri", "redirect", "redirect_url", "redirect_uri", "return", "returnurl",
    "return_url", "returnto", "return_to", "next", "dest", "destination", "continue",
    "to", "goto", "out", "target", "link", "forward", "callback", "r", "u",
}


@register
class OpenRedirect(BaseModule):
    name = "open-redirect"
    title = "Open Redirect"

    async def check_point(self, ctx: ScanContext, point: InjectionPoint) -> None:
        for payload in PAYLOADS:
            url, params, data = point.mutate(payload)
            resp = await ctx.client.request(
                point.method,
                url,
                params=params or None,
                data=data or None,
                follow_redirects=False,
            )
            if not resp.ok:
                continue
            if resp.status not in (301, 302, 303, 307, 308):
                continue
            location = resp.headers.get("location", "")
            if not location:
                continue
            host = (urlparse(location).hostname or "").lower()
            if host == WITNESS:
                likely = point.param.lower() in LIKELY_PARAMS
                ctx.add_finding(
                    Finding(
                        module=self.name,
                        name="Open redirect",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        url=point.base_url,
                        parameter=point.param,
                        method=point.method,
                        payload=payload,
                        evidence=f"HTTP {resp.status} -> Location: {location[:200]}",
                        description=(
                            f"Parameter {point.param!r} is reflected into the redirect "
                            f"Location header, sending users to an attacker-controlled host "
                            f"({WITNESS})."
                            + (" This is a well-known redirect parameter name." if likely else "")
                        ),
                        remediation=REMEDIATION,
                        references=REFERENCES,
                    )
                )
                return
