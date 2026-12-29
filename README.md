# redscan

[![CI](https://github.com/Hubb0x0/redscan/actions/workflows/ci.yml/badge.svg)](https://github.com/Hubb0x0/redscan/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**Modular offensive web security scanner for authorized testing.**

`redscan` crawls a target web application, discovers injection points (query
parameters and form fields), and runs a set of active detection modules covering
the most common OWASP web vulnerability classes. It produces HTML, Markdown and
JSON reports with severity, evidence, a reproduction payload and remediation.

> ## ⚠️ Authorized use only
> redscan sends **active attack payloads**. Only run it against systems **you own**
> or for which you have **explicit, written authorization** to test. Unauthorized
> scanning is illegal in most jurisdictions and can cause outages or data loss.
> You are solely responsible for how you use this tool. The scanner refuses to run
> until you confirm authorization (`--i-am-authorized`).

## Detection modules

| Module | Class | Techniques |
| --- | --- | --- |
| `sqli` | SQL Injection | error-based, boolean-based blind, time-based blind |
| `cmdi` | OS Command Injection | `echo` marker (in-band) + time-based blind (Unix/Windows) |
| `ssti` | Template Injection | arithmetic evaluation across Jinja2/Twig/ERB/FreeMarker/… |
| `xss` | Reflected XSS | unique-marker reflection + context breakout analysis |
| `dom-xss` | DOM-based / Stored XSS | headless Chromium, execution-confirmed via captured `alert()` (needs `browser` extra) |
| `open-redirect` | Open Redirect | external witness host in `Location` |
| `crlf` | CRLF / Response Splitting | CR/LF-injected sentinel header reflected in the response head |
| `host-header` | Host Header Injection | spoofed Host / X-Forwarded-Host reflected in body or redirect |
| `cors` | CORS misconfig | reflected / null / prefix / suffix origin + credentials |
| `ssrf` | SSRF | cloud-metadata signatures (in-band) + out-of-band probes |
| `path-traversal` | Path Traversal / LFI | encoded traversal + `/etc/passwd` & `win.ini` signatures |
| `exposure` | Sensitive File Exposure | `.git`, `.env`, backups, actuator… with 404-baseline + signatures |
| `csrf` | CSRF | state-changing POST forms lacking an anti-CSRF token (heuristic) |
| `graphql` | GraphQL Exposure | endpoint discovery + introspection enabled + query batching |
| `headers` | Headers / Cookies / JWT | HSTS, CSP, XFO, cookie flags, `alg:none` JWT, version leaks |

## Install

```bash
git clone https://github.com/Hubb0x0/redscan.git
cd redscan
python -m venv .venv
# Windows: .venv\Scripts\activate   |  Linux/macOS: source .venv/bin/activate
pip install -e .
```

Requires Python 3.10+.

For the headless-browser module (`dom-xss`), install the optional extra:

```bash
pip install -e ".[browser]"
python -m playwright install chromium
```

Without it, `dom-xss` simply no-ops and the other modules run normally.

### Run with Docker

No local Python needed. The image ships the core scanner (without the headless
`dom-xss` extra, to stay small):

```bash
docker build -t redscan .
docker run --rm -v "$PWD/reports:/home/scanner/reports" redscan \
  https://your-site.example --i-am-authorized -o reports -f html,json
```

The mounted volume keeps the generated reports on the host.

## Usage

```bash
# Full scan (crawl + all modules), HTML + JSON report
redscan https://your-site.example --i-am-authorized

# Only test the given URL, no crawl, SQLi + XSS only
redscan "https://your-site.example/search?q=test" --no-crawl -m sqli -m xss --i-am-authorized

# Through an intercepting proxy (e.g. Burp), with an auth cookie, politely throttled
redscan https://your-site.example \
  --proxy http://127.0.0.1:8080 -b "session=abc123" \
  --delay 0.2 -c 5 --i-am-authorized

# Out-of-band SSRF using a collaborator you control
redscan https://your-site.example --oob-domain xyz.oast.pro --i-am-authorized

# List modules
redscan --list-modules
```

You can also run it as a module: `python -m redscan ...`.

### Key options

- `-m/--module` — enable only specific modules (repeatable); default is all.
- `--no-crawl` — test only the URLs you pass.
- `-c/--concurrency`, `--delay`, `--timeout` — tune load and politeness.
- `-H/--header`, `-b/--cookie` — authenticated scans.
- `--proxy`, `--insecure` — route through Burp/ZAP; skip TLS verification.
- `--oob-domain` — your Interactsh/Collaborator host for blind/OOB detection.
- `-o/--output`, `-f/--format` (`html,md,json`), `--min-severity`.

Exit code is `1` when any High/Critical finding is reported (handy in CI).

## Design

```
redscan/
  core/      HTTP client (async, throttled), targets/injection points, crawler, findings, context
  modules/   one detection module per vuln class (auto-registered)
  payloads/  shared regex signatures (SQL errors, LFI)
  report/    JSON / Markdown / standalone HTML renderers
  engine.py  crawl -> collect injection points -> run modules
  cli.py     argparse CLI + authorization gate
```

Every network request flows through a single throttled async client, so scope,
rate-limiting and instrumentation live in one place. Modules are independent and
discovered via a registry, so adding a new vuln class is one file.

## Development

```bash
pip install -e ".[dev]"
pytest          # unit tests use an in-memory fake HTTP client (no network)
ruff check .
```

## Roadmap ideas

- XXE and insecure-deserialization modules (need XML/serialized endpoints)
- IDOR / access-control testing with multiple sessions
- Authenticated-flow recorder

## License

MIT — see [LICENSE](LICENSE).
