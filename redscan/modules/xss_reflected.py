"""Reflected XSS detection via unique markers and context analysis."""

from __future__ import annotations

import secrets

from ..core.findings import Confidence, Finding, Severity
from ..core.session import ScanContext
from ..core.target import InjectionPoint
from .base import BaseModule, register

REFERENCES = [
    "https://owasp.org/www-community/attacks/xss/",
    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
]
REMEDIATION = (
    "Context-aware output encoding (HTML, attribute, JS, URL) on all reflected input, "
    "plus a strict Content-Security-Policy as defense in depth."
)

# Characters whose survival (unencoded) enables breaking out of a context.
BREAKOUT_CHARS = ["<", ">", '"', "'"]


@register
class ReflectedXss(BaseModule):
    name = "xss"
    title = "Reflected Cross-Site Scripting"

    async def check_point(self, ctx: ScanContext, point: InjectionPoint) -> None:
        marker = "rz" + secrets.token_hex(4)

        # Step 1: does the parameter reflect at all?
        probe_plain = f"{marker}"
        resp = await self._send(ctx, point, probe_plain)
        if not resp.ok or marker not in resp.text:
            return

        # Step 2: which breakout characters survive unencoded?
        probe = f"{marker}<x>\"'{marker}"
        resp2 = await self._send(ctx, point, probe)
        if not resp2.ok or marker not in resp2.text:
            return

        survived = self._surviving_chars(resp2.text, marker)
        if not survived:
            return  # reflected but encoded -> not exploitable as-is

        # Step 3: confirm with a context-appropriate breakout payload.
        confirmed, payload, snippet = await self._confirm(ctx, point, marker, survived)

        severity = Severity.HIGH
        confidence = Confidence.CONFIRMED if confirmed else Confidence.FIRM
        chars = "".join(survived)
        ctx.add_finding(
            Finding(
                module=self.name,
                name="Reflected XSS",
                severity=severity,
                confidence=confidence,
                url=point.base_url,
                parameter=point.param,
                method=point.method,
                payload=payload,
                evidence=snippet[:300],
                description=(
                    f"Input to parameter {point.param!r} is reflected with the characters "
                    f"[{chars}] left unencoded, allowing HTML/JS context breakout."
                ),
                remediation=REMEDIATION,
                references=REFERENCES,
            )
        )

    async def _send(self, ctx, point, value):
        url, params, data = point.mutate(value)
        return await ctx.client.request(
            point.method, url, params=params or None, data=data or None
        )

    def _surviving_chars(self, text: str, marker: str) -> list[str]:
        """Inspect the reflected region *between* paired markers only.

        The step-2 probe is ``{marker}<x>"'{marker}`` so the characters that
        actually came from our input sit strictly between two marker copies.
        Looking only there avoids counting ``<``/``>`` etc. from the page's own
        surrounding HTML (which caused false positives).
        """
        survived: set[str] = set()
        start = 0
        mlen = len(marker)
        while True:
            i = text.find(marker, start)
            if i == -1:
                break
            j = text.find(marker, i + mlen)
            if j == -1:
                break
            inner = text[i + mlen : j]
            for ch in BREAKOUT_CHARS:
                if ch in inner:
                    survived.add(ch)
            start = j + mlen
        # Order deterministically.
        return [c for c in BREAKOUT_CHARS if c in survived]

    async def _confirm(self, ctx, point, marker, survived):
        """Send a realistic payload and verify it reflects verbatim."""
        if "<" in survived and ">" in survived:
            payload = f"{marker}<svg/onload=alert({marker})>"
            needle = f"<svg/onload=alert({marker})>"
        elif '"' in survived:
            payload = f'{marker}" autofocus onfocus=alert({marker}) x="'
            needle = f"onfocus=alert({marker})"
        elif "'" in survived:
            payload = f"{marker}' autofocus onfocus=alert({marker}) x='"
            needle = f"onfocus=alert({marker})"
        else:
            return False, marker, ""
        resp = await self._send(ctx, point, payload)
        if resp.ok and needle in resp.text:
            idx = resp.text.find(needle)
            return True, payload, resp.text[max(0, idx - 20) : idx + len(needle) + 20]
        return False, payload, ""
