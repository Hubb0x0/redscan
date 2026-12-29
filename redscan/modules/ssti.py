"""Server-Side Template Injection detection via arithmetic evaluation.

A unique product ``a*b`` is injected inside several template syntaxes. If the
rendered response contains the *computed* product (and not the literal
expression), the expression was evaluated server-side — a strong SSTI signal
that frequently leads to RCE.
"""

from __future__ import annotations

import secrets

from ..core.findings import Confidence, Finding, Severity
from ..core.session import ScanContext
from ..core.target import InjectionPoint
from .base import BaseModule, register

REFERENCES = [
    "https://portswigger.net/web-security/server-side-template-injection",
    "https://owasp.org/www-project-web-security-testing-guide/",
]
REMEDIATION = (
    "Never render user input as a template. Use logic-less templates or pass user data only "
    "as rendering context/variables, and sandbox the template engine where possible."
)

# Template syntaxes to probe. {expr} is replaced by the arithmetic expression.
ENGINES = [
    ("Jinja2/Twig", "{{{{{expr}}}}}"),      # {{a*b}}
    ("FreeMarker/JSP-EL", "${{{expr}}}"),     # ${a*b}
    ("Ruby/Thymeleaf", "#{{{expr}}}"),        # #{a*b}
    ("ERB", "<%= {expr} %>"),                 # <%= a*b %>
    ("Smarty", "{{{expr}}}"),                 # {a*b}
    ("Razor", "@({expr})"),                   # @(a*b)
    ("Mako/Nunjucks", "${{{expr}}}"),
]


@register
class Ssti(BaseModule):
    name = "ssti"
    title = "Server-Side Template Injection"

    async def check_point(self, ctx: ScanContext, point: InjectionPoint) -> None:
        a = secrets.randbelow(900) + 100  # 100..999
        b = secrets.randbelow(900) + 100
        product = str(a * b)
        expr = f"{a}*{b}"

        base = await self._send(ctx, point, point.original_value or "x")
        if base.ok and product in base.text:
            return  # product already present by chance; avoid false positive

        for engine, template in ENGINES:
            payload = template.format(expr=expr)
            resp = await self._send(ctx, point, payload)
            if not resp.ok:
                continue
            # Evaluated if the computed product appears and the raw expression does not.
            if product in resp.text and expr not in resp.text:
                idx = resp.text.find(product)
                ctx.add_finding(
                    Finding(
                        module=self.name,
                        name=f"Server-Side Template Injection ({engine})",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.CONFIRMED,
                        url=point.base_url,
                        parameter=point.param,
                        method=point.method,
                        payload=payload,
                        evidence=f"{expr} evaluated to {product}: "
                        f"...{resp.text[max(0, idx - 15): idx + len(product) + 5]}...",
                        description=(
                            f"Input to {point.param!r} is evaluated as a {engine} template "
                            f"expression ({payload} returned {product}). SSTI commonly escalates "
                            "to remote code execution."
                        ),
                        remediation=REMEDIATION,
                        references=REFERENCES,
                    )
                )
                return

    async def _send(self, ctx, point, value):
        url, params, data = point.mutate(value)
        return await ctx.client.request(
            point.method, url, params=params or None, data=data or None
        )
