from redscan.core.findings import Confidence, Finding, Severity
from redscan.report import render_html, render_json, render_markdown


def _sample():
    return [
        Finding(
            module="sqli", name="SQL injection (error-based)", severity=Severity.CRITICAL,
            confidence=Confidence.FIRM, url="https://t/p", parameter="id",
            payload="'", evidence="SQL syntax error", description="desc",
            remediation="use parameterized queries", references=["https://owasp.org"],
        ),
        Finding(
            module="headers", name="Missing CSP", severity=Severity.MEDIUM,
            url="https://t/", description="no csp",
        ),
    ]


def _meta():
    return {"date": "2026-01-01", "targets": ["https://t/"], "requests": 10, "duration": 1.2}


def test_render_json():
    import json

    data = json.loads(render_json(_sample(), _meta()))
    assert data["summary"]["Critical"] == 1
    assert len(data["findings"]) == 2
    assert data["findings"][0]["severity"] == "Critical"


def test_render_markdown():
    md = render_markdown(_sample(), _meta())
    assert "# redscan report" in md
    assert "SQL injection" in md
    assert "| Critical | 1 |" in md


def test_render_html_escapes():
    findings = [
        Finding(module="xss", name="Reflected XSS", severity=Severity.HIGH,
                url="https://t/s", parameter="q", payload="<svg onload=alert(1)>")
    ]
    out = render_html(findings, _meta())
    assert "<!DOCTYPE html>" in out
    # The payload must be HTML-escaped, not rendered as a live tag.
    assert "<svg onload=alert(1)>" not in out
    assert "&lt;svg" in out


def test_render_empty():
    assert "No findings" in render_markdown([], _meta())
