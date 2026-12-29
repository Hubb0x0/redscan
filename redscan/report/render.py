"""Render findings to JSON / Markdown / HTML."""

from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path
from typing import Any

from jinja2 import Environment

from ..core.findings import Finding, Severity

SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]
SEVERITY_COLOR = {
    "Critical": "#7c1d1d",
    "High": "#b91c1c",
    "Medium": "#c2660c",
    "Low": "#b59000",
    "Info": "#2563eb",
}


def _summary(findings: list[Finding]) -> dict[str, int]:
    counts = {s.label: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity.label] += 1
    return counts


def render_json(findings: list[Finding], meta: dict[str, Any]) -> str:
    return json.dumps(
        {
            "meta": meta,
            "summary": _summary(findings),
            "findings": [f.to_dict() for f in findings],
        },
        indent=2,
        default=str,
    )


def render_markdown(findings: list[Finding], meta: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# redscan report")
    lines.append("")
    lines.append(f"- **Date:** {meta.get('date')}")
    lines.append(f"- **Targets:** {', '.join(meta.get('targets', []))}")
    lines.append(f"- **Requests sent:** {meta.get('requests')}")
    lines.append(f"- **Duration:** {meta.get('duration')}s")
    lines.append("")
    counts = _summary(findings)
    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("| --- | --- |")
    for sev in SEVERITY_ORDER:
        lines.append(f"| {sev.label} | {counts[sev.label]} |")
    lines.append("")
    if not findings:
        lines.append("_No findings._")
        return "\n".join(lines)

    lines.append("## Findings")
    lines.append("")
    for i, f in enumerate(findings, 1):
        lines.append(f"### {i}. [{f.severity.label}] {f.name}")
        lines.append("")
        lines.append(f"- **Confidence:** {f.confidence.label}")
        lines.append(f"- **URL:** `{f.url}`")
        if f.parameter:
            lines.append(f"- **Parameter:** `{f.parameter}` ({f.method})")
        if f.payload:
            lines.append(f"- **Payload:** `{f.payload}`")
        if f.evidence:
            lines.append(f"- **Evidence:** `{f.evidence}`")
        if f.description:
            lines.append(f"\n{f.description}\n")
        if f.remediation:
            lines.append(f"- **Remediation:** {f.remediation}")
        if f.references:
            lines.append("- **References:** " + ", ".join(f.references))
        lines.append("")
    return "\n".join(lines)


_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>redscan report</title>
<style>
 :root { color-scheme: light dark; }
 body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
        margin: 0; background: #0f1115; color: #e6e6e6; }
 header { padding: 24px 32px; background: #151924; border-bottom: 1px solid #262b38; }
 h1 { margin: 0 0 4px; font-size: 22px; }
 .meta { color: #9aa4b2; font-size: 13px; }
 main { padding: 24px 32px; max-width: 1000px; margin: 0 auto; }
 .cards { display: flex; gap: 12px; flex-wrap: wrap; margin: 16px 0 28px; }
 .card { flex: 1 1 120px; padding: 14px 16px; border-radius: 10px; background: #1a1f2b;
         border: 1px solid #262b38; }
 .card .n { font-size: 26px; font-weight: 700; }
 .card .l { font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: #9aa4b2; }
 .finding { border: 1px solid #262b38; border-radius: 10px; margin: 0 0 14px;
            overflow: hidden; background: #141824; }
 .finding > .head { padding: 12px 16px; display: flex; align-items: center; gap: 10px;
            cursor: pointer; }
 .badge { font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 6px;
          color: #fff; text-transform: uppercase; }
 .finding .body { padding: 0 16px 16px; font-size: 14px; }
 .kv { margin: 6px 0; } .kv b { color: #9aa4b2; font-weight: 600; }
 code, pre { background: #0b0e14; border: 1px solid #262b38; border-radius: 6px;
             padding: 2px 6px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
             font-size: 12.5px; word-break: break-all; }
 pre { padding: 10px; overflow-x: auto; white-space: pre-wrap; }
 a { color: #7aa2f7; }
 .disclaimer { margin-top: 32px; font-size: 12px; color: #6b7280; border-top: 1px solid #262b38;
               padding-top: 16px; }
</style></head>
<body>
<header>
  <h1>redscan report</h1>
  <div class="meta">{{ meta.date }} &middot; targets: {{ meta.targets|join(', ') }}
   &middot; {{ meta.requests }} requests &middot; {{ meta.duration }}s</div>
</header>
<main>
  <div class="cards">
  {% for sev, color in order %}
    <div class="card"><div class="n" style="color:{{ color }}">{{ counts[sev] }}</div>
      <div class="l">{{ sev }}</div></div>
  {% endfor %}
  </div>
  {% if not findings %}<p>No findings.</p>{% endif %}
  {% for f in findings %}
  <div class="finding">
    <div class="head" onclick="this.parentNode.querySelector('.body').style.display =
        (this.parentNode.querySelector('.body').style.display==='none'?'block':'none')">
      <span class="badge" style="background:{{ color_of(f.severity) }}">{{ f.severity }}</span>
      <strong>{{ f.name }}</strong>
      <span style="color:#6b7280;font-size:12px;margin-left:auto">{{ f.module }} &middot; {{ f.confidence }}</span>
    </div>
    <div class="body">
      <div class="kv"><b>URL:</b> <code>{{ f.url }}</code></div>
      {% if f.parameter %}<div class="kv"><b>Parameter:</b> <code>{{ f.parameter }}</code> ({{ f.method }})</div>{% endif %}
      {% if f.payload %}<div class="kv"><b>Payload:</b> <code>{{ f.payload }}</code></div>{% endif %}
      {% if f.evidence %}<div class="kv"><b>Evidence:</b><pre>{{ f.evidence }}</pre></div>{% endif %}
      {% if f.description %}<p>{{ f.description }}</p>{% endif %}
      {% if f.remediation %}<div class="kv"><b>Remediation:</b> {{ f.remediation }}</div>{% endif %}
      {% if f.references %}<div class="kv"><b>References:</b>
        {% for r in f.references %}<a href="{{ r }}">{{ r }}</a>{% if not loop.last %}, {% endif %}{% endfor %}</div>{% endif %}
    </div>
  </div>
  {% endfor %}
  <div class="disclaimer">Generated by redscan for authorized security testing only.</div>
</main>
</body></html>"""


def render_html(findings: list[Finding], meta: dict[str, Any]) -> str:
    env = Environment(autoescape=True)
    template = env.from_string(_HTML_TEMPLATE)
    counts = _summary(findings)
    return template.render(
        meta=meta,
        findings=[f.to_dict() for f in findings],
        counts=counts,
        order=[(s.label, SEVERITY_COLOR[s.label]) for s in SEVERITY_ORDER],
        color_of=lambda label: SEVERITY_COLOR.get(label, "#2563eb"),
    )


def write_reports(
    findings: list[Finding],
    meta: dict[str, Any],
    out_dir: str | Path,
    formats: list[str],
) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    written: list[Path] = []
    renderers = {
        "json": (render_json, "json"),
        "md": (render_markdown, "md"),
        "markdown": (render_markdown, "md"),
        "html": (render_html, "html"),
    }
    for fmt in formats:
        if fmt not in renderers:
            continue
        func, ext = renderers[fmt]
        path = out / f"redscan-{stamp}.{ext}"
        path.write_text(func(findings, meta), encoding="utf-8")
        written.append(path)
    return written
