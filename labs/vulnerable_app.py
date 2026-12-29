"""Deliberately vulnerable web app — LOCAL TEST FIXTURE for redscan.

⚠️  This app intentionally contains security vulnerabilities. It exists ONLY to
validate the scanner end-to-end. It binds to 127.0.0.1 and must NEVER be exposed
to a network. Each endpoint reproduces one vulnerability class so the matching
redscan module has something real to find.

Run:  python labs/vulnerable_app.py [port]        (default 8099)
Scan: redscan http://127.0.0.1:8099 --i-am-authorized
"""

from __future__ import annotations

import html
import json
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# JWT with alg=none (header {"alg":"none","typ":"JWT"}).
JWT_NONE = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjMifQ."

HOME = """<!DOCTYPE html><html><head><title>vuln lab</title></head><body>
<h1>redscan test lab</h1>
<ul>
 <li><a href="/search?q=hello">search (reflected XSS)</a></li>
 <li><a href="/product?id=1&cat=2">product (SQLi)</a></li>
 <li><a href="/go?next=/home">redirect (open redirect)</a></li>
 <li><a href="/download?file=report.txt">download (path traversal)</a></li>
 <li><a href="/greet?name=guest">greet (SSTI)</a></li>
 <li><a href="/ping?host=127.0.0.1">ping (command injection)</a></li>
 <li><a href="/setlang?lang=en">setlang (CRLF)</a></li>
 <li><a href="/dom?name=guest">dom (DOM XSS)</a></li>
 <li><a href="/api/data?user=1">api (CORS)</a></li>
</ul>
<form action="/search" method="GET">
  <input type="text" name="q" value="x"><input type="submit">
</form>
<form action="/login" method="POST">
  <input name="username"><input name="password" type="password"><input type="submit">
</form>
</body></html>"""

# Matches an arithmetic expression wrapped in a template syntax, e.g. {{12*34}}.
_SSTI_RE = re.compile(r"(?:\{\{|\$\{|#\{|<%=|\{|@\()\s*(\d+)\s*\*\s*(\d+)\s*(?:\}\}|\}|%>|\))")
_SLEEP_RE = re.compile(r"(?:sleep|timeout\s+/t|ping\s+-n)\s+(\d+)", re.IGNORECASE)
_ECHO_RE = re.compile(r"echo\s+([A-Za-z0-9_]+)")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # keep test output quiet
        pass

    def _send(self, body, status=200, ctype="text/html", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        origin = self.headers.get("Origin")
        if origin:  # CORS misconfig: reflect Origin + allow credentials
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Set-Cookie", "session=abc123; Path=/")  # missing flags
        self.send_header("Set-Cookie", f"jwt={JWT_NONE}; Path=/")  # alg=none JWT
        self.send_header("Server", "VulnLab/1.0")  # version disclosure
        for k, v in extra or []:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        path = u.path

        if path == "/":
            # Host header injection: reflect the Host header into the body.
            host = self.headers.get("Host", "")
            return self._send(HOME + f"\n<!-- canonical: http://{host}/ -->")

        if path == "/setlang":  # CRLF injection: write user input into response headers
            lang = q.get("lang", "")
            extra = []
            for seg in re.split(r"\r\n|\r|\n", lang)[1:]:
                mm = re.match(r"^([A-Za-z0-9-]+):\s*(.+)$", seg.strip())
                if mm:
                    extra.append((mm.group(1), mm.group(2)))
            return self._send("language set", ctype="text/plain", extra=extra)

        if path == "/.env":  # sensitive file exposure
            return self._send(
                "APP_ENV=production\nAPP_KEY=base64:QUJDREVGRw==\nDB_PASSWORD=s3cr3t\n",
                ctype="text/plain",
            )
        if path == "/.git/HEAD":
            return self._send("ref: refs/heads/main\n", ctype="text/plain")
        if path == "/.git/config":
            return self._send("[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
                              ctype="text/plain")

        if path == "/search":  # reflected XSS
            return self._send(f"<html><body><h2>Results for {q.get('q', '')}</h2></body></html>")

        if path == "/product":  # error-based SQLi
            pid = q.get("id", "")
            if "'" in pid or '"' in pid:
                return self._send(
                    "<b>Database error:</b> You have an error in your SQL syntax; check the "
                    f"manual that corresponds to your MySQL server version near '{pid}'",
                    status=500,
                )
            return self._send(f"<html><body>Product #{pid}</body></html>")

        if path == "/go":  # open redirect
            return self._send("", status=302, extra=[("Location", q.get("next", "/"))])

        if path == "/download":  # path traversal
            f = q.get("file", "").lower()
            if "etc/passwd" in f or "etc%2fpasswd" in f:
                return self._send(
                    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
                    ctype="text/plain",
                )
            return self._send("report contents", ctype="text/plain")

        if path == "/greet":  # SSTI
            name = q.get("name", "")
            m = _SSTI_RE.search(name)
            if m:  # evaluate the template expression
                return self._send(f"<html><body>Hello {int(m.group(1)) * int(m.group(2))}</body></html>")
            return self._send(f"<html><body>Hello {html.escape(name)}</body></html>")

        if path == "/ping":  # OS command injection
            host = q.get("host", "")
            echo = _ECHO_RE.search(host)
            if echo:  # in-band: reflect the echoed marker
                return self._send(f"PING output: {echo.group(1)}", ctype="text/plain")
            s = _SLEEP_RE.search(host)
            if s:  # time-based: actually sleep
                time.sleep(min(int(s.group(1)), 6))
            return self._send(f"PING {html.escape(host)}: alive", ctype="text/plain")

        if path == "/dom":  # DOM-based XSS: unsafe innerHTML sink (query + hash)
            return self._send(
                "<html><body><div id=out></div><script>"
                "var p=new URLSearchParams(location.search);"
                "document.getElementById('out').innerHTML=p.get('name')||'';"
                "var h=decodeURIComponent(location.hash.slice(1));"
                "if(h){document.getElementById('out').innerHTML+=h;}"
                "</script></body></html>"
            )

        if path == "/api/data":
            return self._send('{"user": "1", "ok": true}', ctype="application/json")

        return self._send("<h1>404</h1>", status=404)

    def do_POST(self):
        u = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode(errors="replace")

        if u.path == "/graphql":  # GraphQL with introspection + batching enabled
            try:
                body = json.loads(raw)
            except ValueError:
                body = {}
            if isinstance(body, list):
                out = [{"data": {"__typename": "Query"}} for _ in body]
                return self._send(json.dumps(out), ctype="application/json")
            query = body.get("query", "") if isinstance(body, dict) else ""
            if "__schema" in query:
                schema = {"data": {"__schema": {"queryType": {"name": "Query"},
                          "types": [{"name": "Query"}, {"name": "User"}]}}}
                return self._send(json.dumps(schema), ctype="application/json")
            return self._send(json.dumps({"data": {"__typename": "Query"}}),
                              ctype="application/json")

        p = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        user = p.get("username", "")
        if "'" in user or '"' in user:  # SQLi on login
            return self._send(f"SQL syntax error near '{user}' -- check your MySQL server", status=500)
        return self._send(f"<html><body>Hello {user}</body></html>")  # reflected XSS


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"vuln lab listening on http://127.0.0.1:{port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
