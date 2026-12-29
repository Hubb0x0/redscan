"""Scan orchestration: crawl, collect injection points, run modules."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .core.crawler import Crawler
from .core.findings import Finding
from .core.http import HttpClient
from .core.session import ScanConfig, ScanContext
from .core.target import Scope, points_from_form, points_from_url
from .modules import get_modules


@dataclass
class ScanResult:
    findings: list[Finding]
    meta: dict[str, Any]


ProgressCB = Callable[[str], None]


async def run_scan(config: ScanConfig, progress: ProgressCB | None = None) -> ScanResult:
    def say(msg: str) -> None:
        if progress:
            progress(msg)

    start = time.perf_counter()
    client = HttpClient(
        concurrency=config.concurrency,
        delay=config.delay,
        timeout=config.timeout,
        headers=config.headers,
        cookies=config.cookies,
        proxy=config.proxy,
        verify_tls=config.verify_tls,
    )
    scope = Scope.from_seed(config.targets[0], include_subdomains=config.include_subdomains)
    for t in config.targets[1:]:
        s = Scope.from_seed(t)
        scope.allowed_hosts |= s.allowed_hosts

    ctx = ScanContext(config, client, scope)

    try:
        pages: list[str] = list(config.targets)
        injection_points = []

        if config.crawl:
            say("Crawling target(s)...")
            crawler = Crawler(
                client, scope, max_pages=config.max_pages, max_depth=config.max_depth
            )
            crawl = await crawler.crawl(config.targets)
            pages = list(dict.fromkeys(pages + crawl.all_urls))
            say(f"Discovered {len(crawl.all_urls)} URL(s), {len(crawl.forms)} form(s).")
            for url in crawl.urls:
                injection_points.extend(points_from_url(url))
            for form in crawl.forms:
                injection_points.extend(
                    points_from_form(form.action, form.method, form.fields)
                )
            ctx.forms = crawl.forms

        # Always include injection points from the seed URLs themselves.
        for t in config.targets:
            injection_points.extend(points_from_url(t))

        # Deduplicate injection points.
        unique: dict[tuple, Any] = {}
        for p in injection_points:
            unique[(p.base_url, p.method, p.param, p.place)] = p
        ctx.injection_points = list(unique.values())
        ctx.pages = pages
        say(f"Testing {len(ctx.injection_points)} injection point(s) across {len(pages)} page(s).")

        modules = get_modules(config.enabled_modules)
        for module in modules:
            if module.needs_injection_points and not ctx.injection_points:
                continue
            say(f"Running module: {module.name}")
            await module.run(ctx)

    finally:
        await client.aclose()

    duration = round(time.perf_counter() - start, 1)
    meta = {
        "date": time.strftime("%Y-%m-%d %H:%M:%S"),
        "targets": config.targets,
        "requests": client.request_count,
        "duration": duration,
        "pages": len(ctx.pages),
        "injection_points": len(ctx.injection_points),
        "modules": [m.name for m in get_modules(config.enabled_modules)],
    }
    return ScanResult(findings=ctx.findings, meta=meta)
