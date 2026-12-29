"""Scan context shared across all detection modules."""

from __future__ import annotations

from dataclasses import dataclass, field

from .findings import Finding
from .http import HttpClient
from .target import InjectionPoint, Scope


@dataclass
class ScanConfig:
    targets: list[str]
    concurrency: int = 10
    delay: float = 0.0
    timeout: float = 15.0
    max_pages: int = 100
    max_depth: int = 3
    crawl: bool = True
    include_subdomains: bool = True
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    proxy: str | None = None
    verify_tls: bool = True
    # Out-of-band collaborator domain for SSRF/blind detection, e.g. an
    # Interactsh/Burp Collaborator host the operator controls.
    oob_domain: str | None = None
    enabled_modules: list[str] | None = None  # None = all


class ScanContext:
    def __init__(self, config: ScanConfig, client: HttpClient, scope: Scope) -> None:
        self.config = config
        self.client = client
        self.scope = scope
        self._findings: list[Finding] = []
        self._seen: set[tuple] = set()
        self.injection_points: list[InjectionPoint] = []
        # In-scope page URLs discovered during crawling (for per-URL modules).
        self.pages: list[str] = []
        # Forms discovered during crawling (for the CSRF module).
        self.forms: list = []

    def add_finding(self, finding: Finding) -> bool:
        """Record a finding, collapsing duplicates. Returns True if new."""
        key = finding.dedup_key()
        if key in self._seen:
            return False
        self._seen.add(key)
        self._findings.append(finding)
        return True

    @property
    def findings(self) -> list[Finding]:
        return sorted(
            self._findings,
            key=lambda f: (-int(f.severity), -int(f.confidence), f.module),
        )
