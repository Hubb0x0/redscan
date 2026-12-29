"""DOM-based and stored XSS detection using a headless browser (Playwright).

Unlike the `xss` module (which inspects raw HTML for reflection), this module
*renders* the page in Chromium and confirms **execution**: every payload calls
``alert('<marker>')`` and a ``dialog`` listener catches it. That proves the
script ran, catching DOM-sink XSS (e.g. ``location.hash`` -> ``innerHTML``) and
stored XSS that raw-HTML inspection misses.

Optional: requires the `browser` extra (``pip install redscan[browser]`` then
``playwright install chromium``). If Playwright is unavailable the module
no-ops so the rest of the scan is unaffected.
"""

from __future__ import annotations

import secrets
from urllib.parse import urlencode

from ..core.findings import Confidence, Finding, Severity
from ..core.session import ScanContext
from .base import BaseModule, register

REFERENCES = [
    "https://owasp.org/www-community/attacks/DOM_Based_XSS",
    "https://portswigger.net/web-security/cross-site-scripting/dom-based",
]
REMEDIATION = (
    "Avoid dangerous sinks (innerHTML, document.write, eval) with untrusted data; use safe DOM "
    "APIs (textContent), framework auto-escaping and Trusted Types, plus a strict CSP."
)

CAP_POINTS = 25   # bound headless work per scan
NAV_TIMEOUT = 8000
SETTLE_MS = 350

# {m} is a unique marker that becomes the alert() message.
PAYLOADS = [
    "<img src=x onerror=alert('{m}')>",
    "\"><img src=x onerror=alert('{m}')>",
    "'><svg onload=alert('{m}')>",
    "<svg onload=alert('{m}')>",
]


@register
class DomXss(BaseModule):
    name = "dom-xss"
    title = "DOM-based / Stored XSS (headless)"

    async def run(self, ctx: ScanContext) -> None:
        try:
            from playwright.async_api import async_playwright
        except Exception:
            return  # browser extra not installed; skip silently

        get_points = [p for p in ctx.injection_points if p.method == "GET"][:CAP_POINTS]
        post_points = [p for p in ctx.injection_points if p.method == "POST"][:CAP_POINTS]
        pages = ctx.pages[:CAP_POINTS]
        if not (get_points or post_points or pages):
            return

        try:
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(args=["--no-sandbox"])
                context = await browser.new_context(ignore_https_errors=True)
                try:
                    for point in get_points:
                        if await self._probe_get(ctx, context, point):
                            continue
                    for url in pages:
                        await self._probe_hash(ctx, context, url)
                    await self._probe_stored(ctx, context, post_points, pages)
                finally:
                    await browser.close()
        except Exception:
            return  # chromium not installed or launch failed; skip

    async def _detect(self, context, url: str, marker: str) -> bool:
        """Load url in a fresh page; return True if alert('marker') fired."""
        page = await context.new_page()
        fired = {"hit": False}

        async def on_dialog(dialog):
            if marker in (dialog.message or ""):
                fired["hit"] = True
            try:
                await dialog.dismiss()
            except Exception:
                pass

        page.on("dialog", on_dialog)
        try:
            await page.goto(url, wait_until="load", timeout=NAV_TIMEOUT)
            await page.wait_for_timeout(SETTLE_MS)
        except Exception:
            pass
        finally:
            await page.close()
        return fired["hit"]

    def _report(self, ctx, kind, url, param, method, payload) -> None:
        ctx.add_finding(
            Finding(
                module=self.name,
                name=f"{kind} XSS (execution confirmed)",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                url=url,
                parameter=param,
                method=method,
                payload=payload,
                evidence="alert() executed in a real browser (dialog captured)",
                description=(
                    f"{kind} XSS confirmed: the injected payload executed JavaScript when the "
                    "page was rendered in a headless browser."
                ),
                remediation=REMEDIATION,
                references=REFERENCES,
            )
        )

    async def _probe_get(self, ctx, context, point) -> bool:
        for tmpl in PAYLOADS:
            marker = "rz" + secrets.token_hex(4)
            payload = tmpl.format(m=marker)
            base, params, _ = point.mutate(payload)
            url = f"{base}?{urlencode(params)}" if params else base
            if await self._detect(context, url, marker):
                self._report(ctx, "DOM/Reflected", point.base_url, point.param, "GET", payload)
                return True
        return False

    async def _probe_hash(self, ctx, context, page_url: str) -> None:
        # Many DOM sinks read location.hash; test it per discovered page.
        marker = "rz" + secrets.token_hex(4)
        payload = f"<img src=x onerror=alert('{marker}')>"
        url = f"{page_url}#{payload}"
        if await self._detect(context, url, marker):
            self._report(ctx, "DOM (hash sink)", page_url, "#fragment", "GET", payload)

    async def _probe_stored(self, ctx, context, post_points, pages) -> None:
        for point in post_points:
            marker = "rz" + secrets.token_hex(4)
            payload = f"<img src=x onerror=alert('{marker}')>"
            url, params, data = point.mutate(payload)
            # Persist via a normal request, then render pages to see if it executes.
            await ctx.client.request(point.method, url, params=params or None, data=data or None)
            for page_url in [point.base_url, *pages]:
                if await self._detect(context, page_url, marker):
                    self._report(ctx, "Stored", page_url, point.param, point.method, payload)
                    break
