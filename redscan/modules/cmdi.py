"""OS command injection detection: marker echo (in-band) and time-based (blind)."""

from __future__ import annotations

import secrets

from ..core.findings import Confidence, Finding, Severity
from ..core.session import ScanContext
from ..core.target import InjectionPoint
from .base import BaseModule, register

REFERENCES = [
    "https://owasp.org/www-community/attacks/Command_Injection",
    "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
]
REMEDIATION = (
    "Avoid shelling out with user input. Use language-native APIs, pass arguments as a list "
    "(never a shell string), and strictly allow-list values. Disable shell metacharacter "
    "interpretation."
)

# In-band: separators chained with `echo <marker>`; the marker must appear verbatim.
ECHO_SEPARATORS = [";", "|", "&&", "||", "&", "\n", "`", "$("]

# Time-based templates; {d} is the delay in seconds. Covers Unix and Windows.
TIME_TEMPLATES = [
    "; sleep {d}",
    "| sleep {d}",
    "|| sleep {d}",
    "& sleep {d}",
    "$(sleep {d})",
    "`sleep {d}`",
    "%0asleep {d}",
    "& ping -n {d} 127.0.0.1",
    "| ping -n {d} 127.0.0.1",
    "& timeout /t {d}",
]


@register
class CommandInjection(BaseModule):
    name = "cmdi"
    title = "OS Command Injection"

    async def check_point(self, ctx: ScanContext, point: InjectionPoint) -> None:
        if await self._echo_based(ctx, point):
            return
        await self._time_based(ctx, point)

    async def _send(self, ctx, point, value, *, append=True):
        url, params, data = point.mutate(value, append=append)
        return await ctx.client.request(
            point.method, url, params=params or None, data=data or None
        )

    async def _echo_based(self, ctx, point) -> bool:
        marker = "rz" + secrets.token_hex(4)
        base = await self._send(ctx, point, point.original_value or "x", append=False)
        base_text = base.text if base.ok else ""
        for sep in ECHO_SEPARATORS:
            if sep == "$(":
                payload = f"$(echo {marker})"
            elif sep == "`":
                payload = f"`echo {marker}`"
            else:
                payload = f"{sep}echo {marker}"
            resp = await self._send(ctx, point, payload)
            if not resp.ok or marker in base_text:
                continue
            # Guard against mere reflection: if the literal `echo <marker>` command
            # text is echoed back, the input was reflected, not executed. A real
            # execution returns the marker WITHOUT the surrounding command string.
            reflected = f"echo {marker}" in resp.text
            if marker in resp.text and not reflected:
                ctx.add_finding(
                    Finding(
                        module=self.name,
                        name="OS command injection (echo marker)",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.CONFIRMED,
                        url=point.base_url,
                        parameter=point.param,
                        method=point.method,
                        payload=payload,
                        evidence=f"marker {marker} reflected after command separator {sep!r}",
                        description=(
                            f"Input to {point.param!r} is passed to an OS shell; an injected "
                            f"`echo {marker}` command executed and its output was returned."
                        ),
                        remediation=REMEDIATION,
                        references=REFERENCES,
                    )
                )
                return True
        return False

    async def _time_based(self, ctx, point) -> bool:
        baseline = await self._send(ctx, point, point.original_value or "x", append=False)
        if not baseline.ok:
            return False
        base_time = baseline.elapsed
        delay = 5
        for template in TIME_TEMPLATES:
            resp = await self._send(ctx, point, template.format(d=delay))
            if not resp.ok or resp.elapsed < base_time + delay * 0.6:
                continue
            confirm = await self._send(ctx, point, template.format(d=2))
            if not confirm.ok:
                continue
            if base_time + 2 * 0.6 <= confirm.elapsed < base_time + delay * 0.6:
                ctx.add_finding(
                    Finding(
                        module=self.name,
                        name="OS command injection (time-based blind)",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.CONFIRMED,
                        url=point.base_url,
                        parameter=point.param,
                        method=point.method,
                        payload=template.format(d=delay),
                        evidence=(
                            f"baseline={base_time:.2f}s delay(5s)->{resp.elapsed:.2f}s "
                            f"delay(2s)->{confirm.elapsed:.2f}s"
                        ),
                        description=(
                            f"Injecting a time-delay command into {point.param!r} made the "
                            "response time scale with the requested delay, confirming blind OS "
                            "command injection."
                        ),
                        remediation=REMEDIATION,
                        references=REFERENCES,
                    )
                )
                return True
        return False
