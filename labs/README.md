# labs/ — local test targets

Deliberately **vulnerable** applications used to validate redscan end-to-end,
without touching any third-party system.

> ⚠️ **These apps are intentionally insecure.** Run them only on `localhost`.
> Never deploy or expose them to a network.

## vulnerable_app.py

A zero-dependency (stdlib-only) HTTP app that reproduces one vulnerability per
endpoint:

| Endpoint | Vulnerability | redscan module |
| --- | --- | --- |
| `/search?q=` | Reflected XSS | `xss` |
| `/product?id=` | Error-based SQLi | `sqli` |
| `/login` (POST) | SQLi + XSS + no CSRF token | `sqli`, `xss`, `csrf` |
| `/graphql` (POST) | introspection + batching enabled | `graphql` |
| `/go?next=` | Open redirect | `open-redirect` |
| `/download?file=` | Path traversal / LFI | `path-traversal` |
| `/greet?name=` | SSTI (arithmetic eval) | `ssti` |
| `/ping?host=` | OS command injection | `cmdi` |
| `/setlang?lang=` | CRLF / response splitting | `crlf` |
| `/dom?name=` + `#` | DOM-based XSS (innerHTML sink) | `dom-xss` |
| `/` (Host header) | Host header reflected in body | `host-header` |
| `/.env`, `/.git/HEAD`, `/.git/config` | sensitive file exposure | `exposure` |
| all responses | reflected-Origin CORS, cookies w/o flags, `alg:none` JWT, missing headers | `cors`, `headers` |

### Run it and scan it

```bash
# terminal 1
python labs/vulnerable_app.py 8099

# terminal 2
redscan http://127.0.0.1:8099 --i-am-authorized
```

You should see findings across every module (several Critical/High).
