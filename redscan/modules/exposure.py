"""Sensitive file / information exposure probing.

Requests well-known sensitive paths and reports a hit only when the response
matches a content signature and that signature is absent from a random
non-existent-path baseline (defeats catch-all 200 / SPA fallbacks).
"""

from __future__ import annotations

import asyncio
import re
import secrets
from urllib.parse import urlparse

from ..core.findings import Confidence, Finding, Severity
from ..core.session import ScanContext
from .base import BaseModule, register

REFERENCES = [
    "https://owasp.org/www-project-web-security-testing-guide/",
    "https://cwe.mitre.org/data/definitions/538.html",
]

# (path, signature, severity, label)
PROBES: list[tuple[str, str, Severity, str]] = [
    (".git/HEAD", r"ref:\s*refs/", Severity.HIGH, "Exposed .git repository (.git/HEAD)"),
    (".git/config", r"\[core\]", Severity.HIGH, "Exposed .git config"),
    (".env", r"(?mi)^(APP_|DB_|DATABASE_|SECRET|API_|AWS_|MAIL_|REDIS_|JWT_)[A-Z0-9_]*=",
     Severity.HIGH, "Exposed .env file"),
    ("wp-config.php.bak", r"DB_PASSWORD", Severity.HIGH, "Exposed WordPress config backup"),
    ("backup.sql", r"(?i)(INSERT INTO|CREATE TABLE|DROP TABLE)", Severity.HIGH,
     "Exposed SQL dump"),
    ("server-status", r"Apache Server Status", Severity.MEDIUM, "Apache server-status exposed"),
    ("phpinfo.php", r"phpinfo\(\)|<title>PHP \d", Severity.MEDIUM, "phpinfo() exposed"),
    (".svn/entries", r"(?m)^(dir|\d+)$|svn:", Severity.MEDIUM, "Exposed .svn metadata"),
    ("actuator/env", r"\"activeProfiles\"|\"propertySources\"", Severity.MEDIUM,
     "Spring Boot actuator env exposed"),
    (".htaccess", r"RewriteEngine|AuthType|RewriteRule", Severity.LOW, "Readable .htaccess"),
]

REMEDIATION = (
    "Block access to VCS directories, dotfiles, backups and debug endpoints at the web server, "
    "keep them out of the web root, and disable directory listing."
)


@register
class SensitiveExposure(BaseModule):
    name = "exposure"
    title = "Sensitive File / Info Exposure"
    needs_injection_points = False

    async def run(self, ctx: ScanContext) -> None:
        targets = ctx.pages or list(ctx.config.targets)
        origins: list[str] = []
        seen: set[str] = set()
        for url in targets:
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
        # Baseline from a path that should not exist.
        baseline = await ctx.client.get(f"{origin}/redscan-{secrets.token_hex(6)}.html")
        base_text = baseline.text if baseline.ok else ""

        async def probe(entry) -> None:
            path, sig, sev, label = entry
            resp = await ctx.client.get(f"{origin}/{path}")
            if not resp.ok or resp.status != 200:
                return
            pattern = re.compile(sig)
            if pattern.search(resp.text) and not pattern.search(base_text):
                m = pattern.search(resp.text)
                ctx.add_finding(
                    Finding(
                        module=self.name,
                        name=label,
                        severity=sev,
                        confidence=Confidence.FIRM,
                        url=f"{origin}/{path}",
                        method="GET",
                        evidence=(m.group(0) if m else "")[:160],
                        description=f"{path} is publicly accessible and returned matching content.",
                        remediation=REMEDIATION,
                        references=REFERENCES,
                    )
                )

        await asyncio.gather(*(probe(e) for e in PROBES))
