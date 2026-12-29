"""Security header analysis, cookie flag checks and JWT weakness detection."""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import re
from urllib.parse import urlparse

from ..core.findings import Confidence, Finding, Severity
from ..core.session import ScanContext
from .base import BaseModule, register

HEADER_REF = "https://owasp.org/www-project-secure-headers/"
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


@register
class SecurityHeaders(BaseModule):
    name = "headers"
    title = "Security Headers, Cookies & JWT"
    needs_injection_points = False

    async def run(self, ctx: ScanContext) -> None:
        targets = ctx.pages or list(ctx.config.targets)
        # One probe per host is enough for site-wide headers.
        seen: set[str] = set()
        unique: list[str] = []
        for url in targets:
            host = urlparse(url).netloc
            if host not in seen:
                seen.add(host)
                unique.append(url)

        sem = asyncio.Semaphore(max(1, ctx.config.concurrency))

        async def guarded(url: str) -> None:
            async with sem:
                await self._check(ctx, url)

        await asyncio.gather(*(guarded(u) for u in unique))

    async def _check(self, ctx: ScanContext, url: str) -> None:
        resp = await ctx.client.get(url, follow_redirects=True)
        if not resp.ok:
            return
        h = {k.lower(): v for k, v in resp.headers.items()}
        is_https = urlparse(resp.url).scheme == "https"

        self._headers(ctx, resp.url, h, is_https)
        self._cookies(ctx, resp.url, resp.headers, is_https)
        self._jwt(ctx, resp.url, resp.headers)

    # --- header presence/quality ---------------------------------------------
    def _headers(self, ctx, url, h, is_https) -> None:
        def report(name, sev, desc, remediation):
            ctx.add_finding(
                Finding(
                    module=self.name, name=name, severity=sev, confidence=Confidence.CONFIRMED,
                    url=url, method="GET", description=desc, remediation=remediation,
                    references=[HEADER_REF],
                )
            )

        if is_https and "strict-transport-security" not in h:
            report(
                "Missing Strict-Transport-Security", Severity.MEDIUM,
                "HSTS is not set; clients may be downgraded to HTTP (SSL stripping).",
                "Send Strict-Transport-Security: max-age=63072000; includeSubDomains; preload.",
            )

        csp = h.get("content-security-policy", "")
        if not csp:
            report(
                "Missing Content-Security-Policy", Severity.MEDIUM,
                "No CSP; the main defense-in-depth control against XSS/injection is absent.",
                "Deploy a strict CSP (e.g. default-src 'self'; object-src 'none'; "
                "base-uri 'none'), ideally nonce-based.",
            )
        else:
            lowered = csp.lower()
            if "unsafe-inline" in lowered or "unsafe-eval" in lowered:
                report(
                    "Weak Content-Security-Policy", Severity.LOW,
                    f"CSP allows unsafe directives: {csp[:200]}",
                    "Remove 'unsafe-inline'/'unsafe-eval'; use nonces or hashes.",
                )

        if "x-content-type-options" not in h or "nosniff" not in h.get("x-content-type-options", "").lower():
            report(
                "Missing X-Content-Type-Options: nosniff", Severity.LOW,
                "MIME sniffing is not disabled, enabling some content-type confusion attacks.",
                "Send X-Content-Type-Options: nosniff.",
            )

        frame_ok = "x-frame-options" in h or "frame-ancestors" in h.get("content-security-policy", "").lower()
        if not frame_ok:
            report(
                "Missing clickjacking protection", Severity.LOW,
                "Neither X-Frame-Options nor CSP frame-ancestors is set; page can be framed.",
                "Set X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
            )

        if "referrer-policy" not in h:
            report(
                "Missing Referrer-Policy", Severity.INFO,
                "No Referrer-Policy; full URLs may leak to third parties via Referer.",
                "Set Referrer-Policy: strict-origin-when-cross-origin (or stricter).",
            )

        for leak in ("server", "x-powered-by", "x-aspnet-version"):
            val = h.get(leak)
            if val and any(ch.isdigit() for ch in val):
                report(
                    f"Version disclosure via {leak}", Severity.INFO,
                    f"Response header '{leak}: {val}' discloses software version details.",
                    f"Remove or obfuscate the {leak} header.",
                )

    # --- cookie flags ---------------------------------------------------------
    def _cookies(self, ctx, url, headers, is_https) -> None:
        set_cookies = headers.get_list("set-cookie") if hasattr(headers, "get_list") else []
        for raw in set_cookies:
            name = raw.split("=", 1)[0].strip()
            attrs = raw.lower()
            missing = []
            if "httponly" not in attrs:
                missing.append("HttpOnly")
            if is_https and "secure" not in attrs:
                missing.append("Secure")
            if "samesite" not in attrs:
                missing.append("SameSite")
            if missing:
                ctx.add_finding(
                    Finding(
                        module=self.name,
                        name=f"Cookie missing flags: {name}",
                        severity=Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        url=url, method="GET",
                        evidence=f"Set-Cookie: {raw[:160]}",
                        description=f"Cookie {name!r} is missing: {', '.join(missing)}.",
                        remediation="Set HttpOnly, Secure and an explicit SameSite on session cookies.",
                        references=[HEADER_REF],
                    )
                )

    # --- JWT weaknesses -------------------------------------------------------
    def _jwt(self, ctx, url, headers) -> None:
        blob = " ".join(
            [headers.get("authorization", "")]
            + (headers.get_list("set-cookie") if hasattr(headers, "get_list") else [])
        )
        for token in set(JWT_RE.findall(blob)):
            try:
                header_seg = token.split(".")[0]
                header = json.loads(_b64url_decode(header_seg))
            except (ValueError, binascii.Error, json.JSONDecodeError):
                continue
            alg = str(header.get("alg", "")).lower()
            if alg == "none":
                ctx.add_finding(
                    Finding(
                        module=self.name,
                        name="JWT with alg=none",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.CONFIRMED,
                        url=url, method="GET",
                        evidence=f"JWT header: {header}",
                        description="A JWT uses alg=none, meaning its signature is not verified.",
                        remediation="Reject alg=none; pin expected algorithms server-side.",
                        references=["https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html"],
                    )
                )
            elif alg.startswith("hs"):
                ctx.add_finding(
                    Finding(
                        module=self.name,
                        name="JWT uses HMAC (brute-forceable secret)",
                        severity=Severity.INFO,
                        confidence=Confidence.FIRM,
                        url=url, method="GET",
                        evidence=f"JWT header alg={header.get('alg')}",
                        description=(
                            "HMAC-signed JWT detected. If the signing secret is weak it can be "
                            "brute-forced offline, and HS/RS confusion may allow forgery."
                        ),
                        remediation="Use a long random secret (or asymmetric keys) and verify alg strictly.",
                        references=["https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html"],
                    )
                )
