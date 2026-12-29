"""A small, scope-aware HTML crawler that discovers URLs and forms."""

from __future__ import annotations

import asyncio
import re
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urldefrag, urljoin, urlparse

from bs4 import BeautifulSoup

from .http import HttpClient
from .target import Scope


@dataclass
class DiscoveredForm:
    action: str
    method: str
    fields: dict[str, str] = field(default_factory=dict)


@dataclass
class CrawlResult:
    urls: list[str] = field(default_factory=list)  # URLs that carry query params
    all_urls: list[str] = field(default_factory=list)  # every in-scope URL seen
    forms: list[DiscoveredForm] = field(default_factory=list)


def _default_value(input_type: str, name: str) -> str:
    """A benign default so the form submits without obviously invalid data."""
    t = (input_type or "text").lower()
    if t in ("email",):
        return "test@example.com"
    if t in ("number", "range"):
        return "1"
    if t in ("url",):
        return "https://example.com"
    if t in ("tel",):
        return "1234567890"
    if "search" in (name or "").lower():
        return "test"
    return "redscan"


def extract_forms(base_url: str, html: str) -> list[DiscoveredForm]:
    soup = BeautifulSoup(html, "html.parser")
    forms: list[DiscoveredForm] = []
    for form in soup.find_all("form"):
        action = urljoin(base_url, form.get("action") or base_url)
        method = (form.get("method") or "GET").upper()
        fields: dict[str, str] = {}
        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if not name:
                continue
            itype = inp.get("type", "text")
            if itype.lower() in ("submit", "button", "image", "reset", "file"):
                continue
            value = inp.get("value") or _default_value(itype, name)
            fields[name] = value
        if fields:
            forms.append(DiscoveredForm(action=action, method=method, fields=fields))
    return forms


def extract_links(base_url: str, html: str) -> list[str]:
    soup = BeautifulSoup(html, "html.parser")
    links: list[str] = []
    for tag, attr in (("a", "href"), ("link", "href"), ("script", "src"), ("iframe", "src")):
        for el in soup.find_all(tag):
            raw = el.get(attr)
            if not raw:
                continue
            raw = raw.strip()
            if raw.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
                continue
            absolute = urljoin(base_url, raw)
            absolute, _ = urldefrag(absolute)
            links.append(absolute)
    return links


class Crawler:
    def __init__(
        self,
        client: HttpClient,
        scope: Scope,
        *,
        max_pages: int = 100,
        max_depth: int = 3,
    ) -> None:
        self.client = client
        self.scope = scope
        self.max_pages = max_pages
        self.max_depth = max_depth

    async def _seed_from_robots_sitemap(self, seeds: list[str]) -> list[str]:
        """Pull extra in-scope URLs from robots.txt and sitemap.xml."""
        roots: list[str] = []
        for s in seeds:
            p = urlparse(s)
            root = f"{p.scheme}://{p.netloc}"
            if root not in roots:
                roots.append(root)

        extra: list[str] = []
        sitemaps: list[str] = []
        for root in roots:
            resp = await self.client.get(root + "/robots.txt")
            if resp.ok and resp.status == 200:
                for line in resp.text.splitlines():
                    line = line.strip()
                    if line.lower().startswith("sitemap:"):
                        sitemaps.append(line.split(":", 1)[1].strip())
                    elif line.lower().startswith(("disallow:", "allow:")):
                        path = line.split(":", 1)[1].strip()
                        if path and path != "/" and "*" not in path:
                            extra.append(urljoin(root + "/", path.lstrip("/")))
            sitemaps.append(root + "/sitemap.xml")

        for sm in sitemaps:
            if not self.scope.in_scope(sm):
                continue
            resp = await self.client.get(sm)
            if resp.ok and resp.status == 200 and "<loc" in resp.text.lower():
                for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", resp.text, re.IGNORECASE):
                    extra.append(loc.strip())

        return [u for u in dict.fromkeys(extra) if self.scope.in_scope(u)]

    async def crawl(self, seeds: list[str]) -> CrawlResult:
        result = CrawlResult()
        seen: set[str] = set()
        form_keys: set[tuple] = set()
        extra_seeds = await self._seed_from_robots_sitemap(seeds)
        queue: deque[tuple[str, int]] = deque((s, 0) for s in seeds)
        queue.extend((u, 1) for u in extra_seeds)

        while queue and len(seen) < self.max_pages:
            # Fetch a batch concurrently.
            batch: list[tuple[str, int]] = []
            while queue and len(batch) < 10 and (len(seen) + len(batch)) < self.max_pages:
                url, depth = queue.popleft()
                url, _ = urldefrag(url)
                if url in seen or not self.scope.in_scope(url):
                    continue
                seen.add(url)
                batch.append((url, depth))
            if not batch:
                continue

            responses = await asyncio.gather(*(self.client.get(u) for u, _ in batch))
            for (url, depth), resp in zip(batch, responses):
                if not resp.ok or resp.status >= 400:
                    continue
                result.all_urls.append(url)
                if "?" in url:
                    result.urls.append(url)
                ctype = resp.headers.get("content-type", "")
                if "html" not in ctype.lower():
                    continue

                for form in extract_forms(url, resp.text):
                    key = (form.action, form.method, tuple(sorted(form.fields)))
                    if key not in form_keys:
                        form_keys.add(key)
                        result.forms.append(form)

                if depth < self.max_depth:
                    for link in extract_links(url, resp.text):
                        if self.scope.in_scope(link) and link not in seen:
                            queue.append((link, depth + 1))

        return result
