import json
import re

from conftest import make_ctx

from redscan.core.crawler import DiscoveredForm
from redscan.core.target import points_from_url
from redscan.modules.cmdi import CommandInjection
from redscan.modules.cors import CorsMisconfig
from redscan.modules.crlf import CrlfInjection
from redscan.modules.csrf import Csrf
from redscan.modules.exposure import SensitiveExposure
from redscan.modules.graphql import GraphQL
from redscan.modules.host_header import HostHeaderInjection
from redscan.modules.open_redirect import OpenRedirect
from redscan.modules.path_traversal import PathTraversal
from redscan.modules.security_headers import SecurityHeaders
from redscan.modules.sqli import SqlInjection
from redscan.modules.ssrf import Ssrf
from redscan.modules.ssti import Ssti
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


async def test_ssti_arithmetic_eval():
    def handler(method, url, params, data, headers):
        name = params.get("name", "")
        m = re.search(r"(\d+)\*(\d+)", name)
        if m:  # evaluate like a template engine would
            return {"text": f"Hello {int(m.group(1)) * int(m.group(2))}"}
        return {"text": f"Hello {name}"}

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/greet?name=guest")
    await Ssti().run(ctx)
    assert any("Template Injection" in f.name for f in ctx.findings)
    assert ctx.findings[0].severity.label == "Critical"


async def test_ssti_no_eval_no_finding():
    def handler(method, url, params, data, headers):
        # Reflects the raw expression without evaluating it.
        return {"text": f"Hello {params.get('name', '')}"}

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/greet?name=guest")
    await Ssti().run(ctx)
    assert ctx.findings == []


async def test_cmdi_echo_marker():
    def handler(method, url, params, data, headers):
        host = params.get("host", "")
        m = re.search(r"echo\s+([A-Za-z0-9_]+)", host)
        if m:
            return {"text": f"PING output: {m.group(1)}"}
        return {"text": "alive"}

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/ping?host=127.0.0.1")
    await CommandInjection().run(ctx)
    assert any("echo marker" in f.name for f in ctx.findings)


async def test_cmdi_time_based():
    def handler(method, url, params, data, headers):
        host = params.get("host", "")
        m = re.search(r"(?:sleep|ping -n|timeout /t)\s*(\d+)", host)
        if m:
            return {"text": "alive", "elapsed": int(m.group(1)) + 0.1}
        return {"text": "alive", "elapsed": 0.02}

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/ping?host=127.0.0.1")
    await CommandInjection().run(ctx)
    assert any("time-based" in f.name for f in ctx.findings)


async def test_cmdi_clean_no_finding():
    def handler(method, url, params, data, headers):
        return {"text": "alive", "elapsed": 0.02}

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/ping?host=127.0.0.1")
    await CommandInjection().run(ctx)
    assert ctx.findings == []


async def test_cmdi_reflection_not_flagged():
    # An endpoint that merely reflects the input must NOT be flagged as cmdi.
    def handler(method, url, params, data, headers):
        return {"text": f"Results for {params.get('host', '')}", "elapsed": 0.02}

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/ping?host=127.0.0.1")
    await CommandInjection().run(ctx)
    assert ctx.findings == []


async def test_ssrf_metadata_true_positive():
    def handler(method, url, params, data, headers):
        host = params.get("host", "")
        if "169.254.169.254" in host:  # server actually fetched metadata
            return {"text": "ami-id\nami-launch-index\niam/\nAccessKeyId"}
        return {"text": "ok"}

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/fetch?host=http://a")
    await Ssrf().run(ctx)
    assert any("SSRF" in f.name for f in ctx.findings)


async def test_ssrf_reflection_not_flagged():
    # Reflecting the injected probe URL must NOT trigger the metadata signatures.
    def handler(method, url, params, data, headers):
        return {"text": f"PING {params.get('host', '')}: alive"}

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/ping?host=127.0.0.1")
    await Ssrf().run(ctx)
    assert ctx.findings == []


async def test_crlf_injection():
    from urllib.parse import unquote

    def handler(method, url, params, data, headers):
        # Simulate the server URL-decoding the value into the response headers.
        val = unquote(params.get("page", ""))
        extra = {}
        for seg in re.split(r"\r\n|\r|\n", val)[1:]:
            mm = re.match(r"^([A-Za-z0-9-]+):\s*(.+)$", seg.strip())
            if mm:
                extra[mm.group(1)] = mm.group(2)
        return {"text": "ok", "headers": extra}

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/view?page=1")
    await CrlfInjection().run(ctx)
    assert any("CRLF" in f.name for f in ctx.findings)


async def test_crlf_no_injection():
    def handler(method, url, params, data, headers):
        return {"text": "ok"}  # value never reaches headers

    ctx = make_ctx(handler)
    ctx.injection_points = points_from_url("https://target.test/view?page=1")
    await CrlfInjection().run(ctx)
    assert ctx.findings == []


async def test_host_header_injection():
    def handler(method, url, params, data, headers):
        h = headers.get("Host") or headers.get("X-Forwarded-Host") or ""
        return {"text": f"<link href=http://{h}/app.css>"}

    ctx = make_ctx(handler)
    ctx.pages = ["https://target.test/"]
    await HostHeaderInjection().run(ctx)
    assert any("Host header injection" in f.name for f in ctx.findings)


async def test_exposure_env_and_git():
    def handler(method, url, params, data, headers):
        if url.endswith("/.env"):
            return {"status": 200, "text": "APP_ENV=production\nDB_PASSWORD=x"}
        if url.endswith("/.git/HEAD"):
            return {"status": 200, "text": "ref: refs/heads/main"}
        return {"status": 200, "text": "<html>home</html>"}  # catch-all baseline

    ctx = make_ctx(handler)
    ctx.pages = ["https://target.test/"]
    await SensitiveExposure().run(ctx)
    names = [f.name for f in ctx.findings]
    assert any(".env" in n for n in names)
    assert any(".git" in n for n in names)


async def test_exposure_catch_all_no_false_positive():
    def handler(method, url, params, data, headers):
        # Everything returns the same 200 page (SPA fallback) with no secrets.
        return {"status": 200, "text": "<html><body>app</body></html>"}

    ctx = make_ctx(handler)
    ctx.pages = ["https://target.test/"]
    await SensitiveExposure().run(ctx)
    assert ctx.findings == []


async def test_graphql_introspection_and_batching():
    def handler(method, url, params, data, headers):
        if url.endswith("/graphql"):
            if isinstance(data, list):
                return {"text": json.dumps([{"data": {"__typename": "Query"}} for _ in data])}
            q = data.get("query", "") if isinstance(data, dict) else ""
            if "__schema" in q:
                return {"text": json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}}}})}
            return {"text": json.dumps({"data": {"__typename": "Query"}})}
        return {"status": 404, "text": "nope"}

    ctx = make_ctx(handler)
    ctx.pages = ["https://target.test/"]
    await GraphQL().run(ctx)
    names = [f.name for f in ctx.findings]
    assert any("introspection enabled" in n for n in names)
    assert any("batching enabled" in n for n in names)


async def test_graphql_absent_no_finding():
    def handler(method, url, params, data, headers):
        return {"status": 404, "text": "Not Found"}

    ctx = make_ctx(handler)
    ctx.pages = ["https://target.test/"]
    await GraphQL().run(ctx)
    assert ctx.findings == []


async def test_csrf_form_without_token():
    ctx = make_ctx(lambda *a: {})
    ctx.forms = [
        DiscoveredForm(action="https://target.test/login", method="POST",
                       fields={"username": "", "password": ""})
    ]
    await Csrf().run(ctx)
    assert any("CSRF" in f.name for f in ctx.findings)


async def test_csrf_form_with_token_not_flagged():
    ctx = make_ctx(lambda *a: {})
    ctx.forms = [
        DiscoveredForm(action="https://target.test/x", method="POST",
                       fields={"name": "", "csrf_token": "abc"}),
        DiscoveredForm(action="https://target.test/search", method="GET",
                       fields={"q": ""}),  # GET form is not state-changing
    ]
    await Csrf().run(ctx)
    assert ctx.findings == []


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
