"""CSRF heuristic: state-changing forms that carry no anti-CSRF token.

This is a lightweight, crawl-driven check: any POST form whose fields contain no
recognisable CSRF-token field is flagged. It is a heuristic (a site may rely on
SameSite cookies or custom headers), so findings are reported as tentative and
should be confirmed manually.
"""

from __future__ import annotations

from ..core.findings import Confidence, Finding, Severity
from ..core.session import ScanContext
from .base import BaseModule, register

REFERENCES = [
    "https://owasp.org/www-community/attacks/csrf",
    "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
]
REMEDIATION = (
    "Protect state-changing requests with a per-session anti-CSRF token (synchronizer or "
    "double-submit) and set session cookies to SameSite=Lax/Strict."
)

# Substrings that identify an anti-CSRF token field.
TOKEN_HINTS = ("csrf", "xsrf", "_token", "authenticity_token", "requestverificationtoken",
               "nonce", "anti-forgery", "antiforgery")


@register
class Csrf(BaseModule):
    name = "csrf"
    title = "Cross-Site Request Forgery"
    needs_injection_points = False

    async def run(self, ctx: ScanContext) -> None:
        for form in ctx.forms:
            if getattr(form, "method", "GET").upper() != "POST":
                continue  # only state-changing forms are CSRF-relevant
            names = " ".join(form.fields).lower()
            if any(hint in names for hint in TOKEN_HINTS):
                continue
            ctx.add_finding(
                Finding(
                    module=self.name,
                    name="Possible CSRF (POST form without anti-CSRF token)",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.TENTATIVE,
                    url=form.action,
                    method="POST",
                    evidence="form fields: " + ", ".join(sorted(form.fields)),
                    description=(
                        "A state-changing POST form exposes no recognisable anti-CSRF token "
                        "field. If the app does not otherwise validate request origin "
                        "(SameSite cookie, custom header), it may be forgeable cross-site."
                    ),
                    remediation=REMEDIATION,
                    references=REFERENCES,
                )
            )
