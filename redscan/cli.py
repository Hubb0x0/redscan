"""Command-line interface for redscan."""

from __future__ import annotations

import argparse
import asyncio
import sys

from rich.console import Console
from rich.table import Table

from . import __version__
from .core.findings import Severity
from .core.session import ScanConfig
from .engine import run_scan
from .modules import all_modules
from .report import write_reports

console = Console(stderr=True)

BANNER = r"""
             _
 _ _ ___ ___| |___ ___ ___ ___
| '_| -_|  _| |_ -|  _| .'|   |
|_| |___|___|_|___|___|__,|_|_|  v{ver}
 offensive web scanner - authorized testing only
""".strip("\n")

AUTH_NOTICE = (
    "redscan sends active attack payloads. Only scan systems you own or are "
    "explicitly authorized in writing to test. Unauthorized scanning is illegal."
)

SEV_STYLE = {
    "Critical": "bold white on red",
    "High": "bold red",
    "Medium": "yellow",
    "Low": "cyan",
    "Info": "blue",
}


def _parse_kv(values: list[str], sep: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in values or []:
        if sep not in item:
            raise SystemExit(f"Invalid value {item!r}; expected 'key{sep}value'")
        k, v = item.split(sep, 1)
        out[k.strip()] = v.strip()
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="redscan",
        description="Modular offensive web security scanner (authorized testing only).",
    )
    p.add_argument("targets", nargs="*", help="One or more target URLs (http/https).")
    p.add_argument("--version", action="version", version=f"redscan {__version__}")
    p.add_argument("--list-modules", action="store_true", help="List detection modules and exit.")

    g = p.add_argument_group("scope & crawl")
    g.add_argument("--no-crawl", action="store_true", help="Do not crawl; test given URLs only.")
    g.add_argument("--max-pages", type=int, default=100)
    g.add_argument("--max-depth", type=int, default=3)
    g.add_argument("--no-subdomains", action="store_true", help="Restrict scope to exact host.")

    g = p.add_argument_group("modules")
    g.add_argument(
        "-m", "--module", action="append", dest="modules",
        help="Enable only this module (repeatable). Default: all.",
    )

    g = p.add_argument_group("http")
    g.add_argument("-c", "--concurrency", type=int, default=10)
    g.add_argument("--delay", type=float, default=0.0, help="Min seconds between requests.")
    g.add_argument("--timeout", type=float, default=15.0)
    g.add_argument("-H", "--header", action="append", help="Extra header 'Name: Value' (repeatable).")
    g.add_argument("-b", "--cookie", action="append", help="Cookie 'name=value' (repeatable).")
    g.add_argument("--proxy", help="Proxy URL, e.g. http://127.0.0.1:8080")
    g.add_argument("--insecure", action="store_true", help="Disable TLS verification.")
    g.add_argument("--oob-domain", help="Collaborator domain you control, for OOB SSRF probes.")

    g = p.add_argument_group("output")
    g.add_argument("-o", "--output", default="reports", help="Report output directory.")
    g.add_argument(
        "-f", "--format", default="html,json",
        help="Comma-separated report formats: html,md,json. Default: html,json.",
    )
    g.add_argument("--min-severity", default="info",
                   choices=["info", "low", "medium", "high", "critical"],
                   help="Only report findings at or above this severity.")
    g.add_argument("-q", "--quiet", action="store_true")

    g = p.add_argument_group("authorization")
    g.add_argument(
        "--i-am-authorized", action="store_true",
        help="Confirm you are authorized to test the target(s). Required to run.",
    )
    return p


def _confirm_authorization(args) -> bool:
    if args.i_am_authorized:
        return True
    if not sys.stdin.isatty():
        console.print("[red]Refusing to run:[/red] pass --i-am-authorized to confirm authorization.")
        return False
    console.print(f"[yellow]{AUTH_NOTICE}[/yellow]")
    for t in args.targets:
        console.print(f"  target: [bold]{t}[/bold]")
    answer = input("Are you authorized to test the target(s)? type 'yes' to proceed: ")
    return answer.strip().lower() in ("yes", "y")


def _print_summary(result) -> None:
    table = Table(title="redscan findings", show_lines=False)
    table.add_column("Sev")
    table.add_column("Module")
    table.add_column("Finding")
    table.add_column("URL / param", overflow="fold")
    for f in result.findings:
        style = SEV_STYLE.get(f.severity.label, "")
        loc = f.url + (f" [{f.parameter}]" if f.parameter else "")
        table.add_row(f"[{style}]{f.severity.label}[/]", f.module, f.name, loc)
    if result.findings:
        console.print(table)
    counts: dict[str, int] = {}
    for f in result.findings:
        counts[f.severity.label] = counts.get(f.severity.label, 0) + 1
    summary = "  ".join(f"{k}: {v}" for k, v in counts.items()) or "no findings"
    console.print(f"\n[bold]Summary:[/bold] {summary}")
    console.print(
        f"[dim]{result.meta['requests']} requests, "
        f"{result.meta['injection_points']} injection points, "
        f"{result.meta['duration']}s[/dim]"
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_modules:
        for name, cls in sorted(all_modules().items()):
            print(f"{name:16} {cls.title}")
        return 0

    if not args.targets:
        parser.error("at least one target URL is required")

    for t in args.targets:
        if not t.startswith(("http://", "https://")):
            parser.error(f"target must start with http:// or https:// : {t!r}")

    if not args.quiet:
        console.print(f"[bold cyan]{BANNER.format(ver=__version__)}[/bold cyan]\n")

    if not _confirm_authorization(args):
        return 2

    config = ScanConfig(
        targets=args.targets,
        concurrency=args.concurrency,
        delay=args.delay,
        timeout=args.timeout,
        max_pages=args.max_pages,
        max_depth=args.max_depth,
        crawl=not args.no_crawl,
        include_subdomains=not args.no_subdomains,
        headers=_parse_kv(args.header, ":"),
        cookies=_parse_kv(args.cookie, "="),
        proxy=args.proxy,
        verify_tls=not args.insecure,
        oob_domain=args.oob_domain,
        enabled_modules=args.modules,
    )

    def progress(msg: str) -> None:
        if not args.quiet:
            console.print(f"[dim]>[/dim] {msg}")

    try:
        result = asyncio.run(run_scan(config, progress))
    except KeyboardInterrupt:
        console.print("\n[red]Interrupted.[/red]")
        return 130
    except KeyError as exc:  # unknown module
        console.print(f"[red]{exc}[/red]")
        return 2

    # Filter by min severity.
    threshold = Severity.from_str(args.min_severity)
    result.findings[:] = [f for f in result.findings if f.severity >= threshold]

    if not args.quiet:
        _print_summary(result)

    formats = [f.strip() for f in args.format.split(",") if f.strip()]
    written = write_reports(result.findings, result.meta, args.output, formats)
    for path in written:
        console.print(f"[green]report:[/green] {path}")

    # Exit code 1 if any High/Critical finding (useful in CI).
    if any(f.severity >= Severity.HIGH for f in result.findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
