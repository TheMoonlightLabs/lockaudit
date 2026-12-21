"""Human-grade CLI for lockaudit."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable, Sequence

from .html_report import render_html_report

SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0,
}

ANSI_COLORS = {
    "CRITICAL": "\033[1;31m",  # bold red
    "HIGH": "\033[31m",        # red
    "MEDIUM": "\033[33m",      # yellow
    "LOW": "\033[36m",         # cyan
    "UNKNOWN": "\033[90m",     # gray
    "BOLD": "\033[1m",
    "DIM": "\033[2m",
    "GREEN": "\033[32m",
    "RESET": "\033[0m",
}


def _use_color(no_color_flag: bool, stream: Any) -> bool:
    if no_color_flag or os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def _colorize(text: str, key: str, enabled: bool) -> str:
    if not enabled or key not in ANSI_COLORS:
        return text
    return f"{ANSI_COLORS[key]}{text}{ANSI_COLORS['RESET']}"


def _truncate(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    return text[: max_len - 1] + "…"


def format_table(findings: list[dict[str, Any]], *, color: bool = False) -> str:
    """Render findings as a clean, human-readable terminal table."""
    if not findings:
        msg = "No vulnerabilities found."
        return _colorize(msg, "GREEN", color)

    sorted_findings = sorted(
        findings,
        key=lambda f: (
            -SEVERITY_ORDER.get(str(f.get("severity", "UNKNOWN")).upper(), 0),
            str(f.get("package", "")),
            str(f.get("id", "")),
        ),
    )

    headers = ("SEVERITY", "ID", "PACKAGE", "INSTALLED", "FIXED", "SUMMARY")
    rows: list[tuple[str, str, str, str, str, str]] = []
    for f in sorted_findings:
        sev = str(f.get("severity", "UNKNOWN")).upper()
        fid = str(f.get("id", ""))
        pkg = str(f.get("package", ""))
        ver = str(f.get("version", ""))
        fixed = str(f.get("fixed_version") or "-")
        summary = _truncate(str(f.get("summary", "")).replace("\n", " "), 48)
        rows.append((sev, fid, pkg, ver, fixed, summary))

    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def fmt_row(cells: Sequence[str], is_header: bool = False) -> str:
        parts = []
        for i, cell in enumerate(cells):
            padded = cell.ljust(widths[i])
            if i == 0 and not is_header:
                padded = _colorize(padded, cell, color)
            elif is_header:
                padded = _colorize(padded, "BOLD", color)
            parts.append(padded)
        return "  ".join(parts)

    lines = [fmt_row(headers, is_header=True)]
    lines.append("  ".join("-" * w for w in widths))
    for row in rows:
        lines.append(fmt_row(row))

    counts: dict[str, int] = {}
    for f in sorted_findings:
        sev = str(f.get("severity", "UNKNOWN")).upper()
        counts[sev] = counts.get(sev, 0) + 1

    summary_parts = [
        f"{counts[s]} {s.lower()}"
        for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
        if counts.get(s, 0) > 0
    ]
    lines.append("")
    lines.append(f"Total: {len(sorted_findings)} findings ({', '.join(summary_parts)})")
    return "\n".join(lines)


def exceeds_threshold(findings: list[dict[str, Any]], threshold: str) -> bool:
    """Return True if any finding meets or exceeds the severity threshold."""
    if threshold.lower() == "none":
        return False
    min_rank = SEVERITY_ORDER.get(threshold.upper(), 3)
    return any(
        SEVERITY_ORDER.get(str(f.get("severity", "UNKNOWN")).upper(), 0) >= min_rank
        for f in findings
    )


def _default_scan(target: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Placeholder until core parsers + OSV client land in PR #1."""
    raise RuntimeError(
        f"Core scanner not yet integrated for '{target}'. "
        "Waiting on lockaudit.parsers / lockaudit.osv."
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lockaudit",
        description="Zero-dependency multi-ecosystem lockfile vulnerability auditor via OSV.dev.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="lockaudit 0.1.0",
    )
    subparsers = parser.add_subparsers(dest="command")

    scan_p = subparsers.add_parser(
        "scan",
        help="Scan a directory or lockfile for known vulnerabilities.",
    )
    scan_p.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Directory or lockfile path to scan (default: .)",
    )
    scan_p.add_argument(
        "-f",
        "--format",
        choices=("table", "json", "sarif", "html"),
        default="table",
        help="Output format (default: table)",
    )
    scan_p.add_argument(
        "-o",
        "--output",
        help="Write output to file instead of stdout.",
    )
    scan_p.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Exit with code 1 if findings meet or exceed this severity (default: high).",
    )
    scan_p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output.",
    )
    scan_p.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress progress/status messages on stderr.",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    scan_fn: Callable[[Path], tuple[list[dict[str, Any]], dict[str, Any]]] | None = None,
    sarif_fn: Callable[[list[dict[str, Any]], dict[str, Any]], dict[str, Any]] | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command is None:
        parser.print_help()
        return 0

    target = Path(args.path)
    if not target.exists():
        print(f"error: path does not exist: {target}", file=sys.stderr)
        return 2

    runner = scan_fn or _default_scan
    try:
        findings, meta = runner(target)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    fmt = args.format
    if fmt == "json":
        rendered = json.dumps({"meta": meta, "findings": findings}, indent=2)
    elif fmt == "html":
        rendered = render_html_report(findings, target=str(target), scanned_lockfiles=meta.get("scanned_lockfiles", ()))
    elif fmt == "sarif":
        if sarif_fn is None:
            print("error: SARIF formatter not yet integrated.", file=sys.stderr)
            return 2
        rendered = json.dumps(sarif_fn(findings, meta), indent=2)
    else:
        use_color = _use_color(args.no_color, sys.stdout) and not args.output
        rendered = format_table(findings, color=use_color)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        if not args.quiet:
            print(f"Wrote {fmt} report to {out_path}", file=sys.stderr)
    else:
        print(rendered)

    return 1 if exceeds_threshold(findings, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
