from conftest import make_ctx

from redscan.core.target import points_from_url
from redscan.modules.cors import CorsMisconfig
from redscan.modules.open_redirect import OpenRedirect
from redscan.modules.path_traversal import PathTraversal
from redscan.modules.security_headers import SecurityHeaders
from redscan.modules.sqli import SqlInjection
from redscan.modules.xss_reflected import ReflectedXss


async def test_sqli_error_based():
    def handler(method, url, params, data, headers):
        val = params.get("id", "")
        if "'" in val or '"' in val:
            return {"text": "You have an error in your SQL syntax near '''"}
        return {"text": "normal page listing products"}

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/p?id=1")
    await SqlInjection().run(ctx)
    names = [f.name for f in ctx.findings]
    assert any("error-based" in n for n in names)
    assert ctx.findings[0].severity.label == "Critical"


async def test_sqli_clean_site_no_finding():
    def handler(method, url, params, data, headers):
        return {"text": "static content, no database here"}

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/p?id=1")
    await SqlInjection().run(ctx)
    assert ctx.findings == []


async def test_xss_reflected():
    def handler(method, url, params, data, headers):
        q = params.get("q", "")
        return {"text": f"<html><body>Results for {q}</body></html>"}

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/s?q=hi")
    await ReflectedXss().run(ctx)
    assert any(f.name == "Reflected XSS" for f in ctx.findings)


async def test_xss_encoded_no_finding():
    def handler(method, url, params, data, headers):
        q = params.get("q", "")
        safe = q.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#39;")
        return {"text": f"<p>{safe}</p>"}

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/s?q=hi")
    await ReflectedXss().run(ctx)
    assert ctx.findings == []


async def test_open_redirect():
    def handler(method, url, params, data, headers):
        nxt = params.get("next", "")
        if nxt:
            return {"status": 302, "headers": {"Location": nxt}}
        return {"status": 200, "text": "home"}

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/go?next=/home")
    await OpenRedirect().run(ctx)
    assert any(f.name == "Open redirect" for f in ctx.findings)


async def test_path_traversal():
    def handler(method, url, params, data, headers):
        f = params.get("file", "")
        if "etc/passwd" in f or "etc%2fpasswd" in f.lower():
            return {"text": "root:x:0:0:root:/root:/bin/bash\n"}
        return {"text": "report contents"}

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/dl?file=report.pdf")
    await PathTraversal().run(ctx)
    assert any("Path traversal" in f.name for f in ctx.findings)


async def test_security_headers_missing():
    def handler(method, url, params, data, headers):
        return {"status": 200, "text": "hello", "headers": {}}

    ctx = make_ctx(handler)
    ctx.pages = ["https://target.test/"]
    await SecurityHeaders().run(ctx)
    names = [f.name for f in ctx.findings]
    assert any("Content-Security-Policy" in n for n in names)
    assert any("Strict-Transport-Security" in n for n in names)


async def test_jwt_alg_none():
    # header {"alg":"none","typ":"JWT"} base64url = eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0
    token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjMifQ."

    def handler(method, url, params, data, headers):
        return {"status": 200, "text": "ok", "headers": {"Set-Cookie": f"session={token}; Path=/"}}

    ctx = make_ctx(handler)
    ctx.pages = ["https://target.test/"]
    await SecurityHeaders().run(ctx)
    assert any(f.name == "JWT with alg=none" for f in ctx.findings)


async def test_cors_reflected_with_credentials():
    def handler(method, url, params, data, headers):
        origin = headers.get("Origin", "")
        return {
            "status": 200,
            "text": "ok",
            "headers": {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
            },
        }

    ctx = make_ctx(handler)
    ctx.pages = ["https://target.test/api"]
    await CorsMisconfig().run(ctx)
    assert any("reflected Origin with credentials" in f.name for f in ctx.findings)
