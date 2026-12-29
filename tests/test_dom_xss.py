"""Integration test for the headless dom-xss module.

Skips automatically when Playwright or its Chromium build is unavailable, so the
rest of the suite still runs without the optional `browser` extra.
"""

import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import make_ctx

from redscan.core.target import points_from_url
from redscan.modules import all_modules

pytest.importorskip("playwright.async_api")

DOM_SINK = (
    "<html><body><div id=out></div><script>"
    "var p=new URLSearchParams(location.search);"
    "document.getElementById('out').innerHTML=p.get('name')||'';"
    "var h=decodeURIComponent(location.hash.slice(1));"
    "if(h){document.getElementById('out').innerHTML+=h;}"
    "</script></body></html>"
)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = DOM_SINK.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


async def _chromium_available() -> bool:
    from playwright.async_api import async_playwright

    try:
        async with async_playwright() as pw:
            b = await pw.chromium.launch(args=["--no-sandbox"])
            await b.close()
        return True
    except Exception:
        return False


def test_dom_xss_registered():
    assert "dom-xss" in all_modules()


async def test_dom_xss_executes_in_browser():
    if not await _chromium_available():
        pytest.skip("Chromium not installed (run: playwright install chromium)")

    from redscan.modules.dom_xss import DomXss

    port = _free_port()
    server = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{port}"
        ctx = make_ctx(lambda *a: {"text": ""}, targets=(base + "/",))
        ctx.injection_points = points_from_url(f"{base}/dom?name=guest")
        ctx.pages = [f"{base}/dom?name=guest"]
        await DomXss().run(ctx)
        assert any("XSS (execution confirmed)" in f.name for f in ctx.findings)
    finally:
        server.shutdown()
