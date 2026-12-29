"""SSRF detection.

Two complementary strategies:

* In-band: inject URLs pointing at loopback / cloud metadata endpoints and
  look for tell-tale response signatures (best-effort, no false-positive-free
  guarantee).
* Out-of-band (OOB): if the operator supplies an `--oob-domain` they control
  (e.g. an Interactsh / Burp Collaborator host), inject unique sub-domains and
  report the tokens to correlate against received DNS/HTTP callbacks.
"""

from __future__ import annotations

import re
import secrets

from ..core.findings import Confidence, Finding, Severity
from ..core.session import ScanContext
from ..core.target import InjectionPoint
from .base import BaseModule, register

REFERENCES = [
    "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
    "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
]
REMEDIATION = (
    "Validate and allow-list outbound destinations, resolve + pin hostnames, block link-local "
    "and private ranges (127.0.0.0/8, 169.254.0.0/16, 10/8, 172.16/12, 192.168/16), and disable "
    "unused URL schemes/redirect following in the fetcher."
)

# In-band probes targeting internal/metadata services.
INBAND_PROBES = [
    "http://169.254.169.254/latest/meta-data/",
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "http://127.0.0.1/",
    "http://localhost/",
    "http://[::1]/",
]

# Signatures that strongly suggest an internal/metadata response was fetched.
META_SIGNATURES = [
    re.compile(r"\bami-id\b"),
    re.compile(r"\binstance-id\b"),
    re.compile(r"\bsecurity-credentials\b"),
    re.compile(r"\biam/\b"),
    re.compile(r"\bAccessKeyId\b"),
    re.compile(r"ami-launch-index"),
]

LIKELY_PARAMS = {
    "url", "uri", "u", "link", "src", "source", "dest", "target", "redirect",
    "fetch", "load", "file", "path", "callback", "webhook", "feed", "host",
    "domain", "proxy", "image", "img", "avatar", "upload", "next", "data", "ref",
}


@register
class Ssrf(BaseModule):
    name = "ssrf"
    title = "Server-Side Request Forgery"

    async def check_point(self, ctx: ScanContext, point: InjectionPoint) -> None:
        # Focus effort on parameters that plausibly take a URL/host.
        likely = point.param.lower() in LIKELY_PARAMS
        if not likely and not ctx.config.oob_domain:
            # Without OOB and on an unlikely param, in-band noise isn't worth it.
            return

        if likely:
            await self._inband(ctx, point)
        if ctx.config.oob_domain:
            await self._oob(ctx, point)

    async def _send(self, ctx, point, value):
        url, params, data = point.mutate(value)
        return await ctx.client.request(
            point.method, url, params=params or None, data=data or None,
            follow_redirects=True,
        )

    async def _inband(self, ctx, point) -> None:
        for probe in INBAND_PROBES:
            resp = await self._send(ctx, point, probe)
            if not resp.ok:
                continue
            # Strip the reflected probe URL first: otherwise the signatures
            # (`iam/`, `security-credentials`, ...) match our own injected payload
            # echoed back, not actual fetched metadata. Real SSRF returns the
            # metadata *body*, which survives removing the probe string.
            cleaned = resp.text.replace(probe, "")
            for sig in META_SIGNATURES:
                m = sig.search(cleaned)
                if m:
                    ctx.add_finding(
                        Finding(
                            module=self.name,
                            name="SSRF (cloud metadata / internal service reachable)",
                            severity=Severity.CRITICAL,
                            confidence=Confidence.FIRM,
                            url=point.base_url,
                            parameter=point.param,
                            method=point.method,
                            payload=probe,
                            evidence=m.group(0),
                            description=(
                                f"Parameter {point.param!r} caused the server to fetch "
                                f"{probe} and return internal/metadata content."
                            ),
                            remediation=REMEDIATION,
                            references=REFERENCES,
                        )
                    )
                    return

    async def _oob(self, ctx, point) -> None:
        token = "r" + secrets.token_hex(6)
        payload = f"http://{token}.{ctx.config.oob_domain}/"
        resp = await self._send(ctx, point, payload)
        # We cannot confirm the callback here; surface the token for correlation.
        ctx.add_finding(
            Finding(
                module=self.name,
                name="SSRF (out-of-band probe sent — verify collaborator)",
                severity=Severity.HIGH,
                confidence=Confidence.TENTATIVE,
                url=point.base_url,
                parameter=point.param,
                method=point.method,
                payload=payload,
                evidence=(
                    f"Injected OOB URL with token {token}. "
                    f"Check your collaborator ({ctx.config.oob_domain}) for a DNS/HTTP "
                    f"callback from this token to confirm. Response status: {resp.status}."
                ),
                description=(
                    "An out-of-band SSRF payload was injected. A received callback on your "
                    "collaborator confirms the server performs attacker-controlled requests."
                ),
                remediation=REMEDIATION,
                references=REFERENCES,
            )
        )
