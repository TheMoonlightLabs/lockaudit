"""Command-line interface for lockaudit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .osv import VulnMatch, query_osv
from .parsers import parse_path
from .sarif import dumps_sarif


def _format_text(matches: list[VulnMatch]) -> str:
    if not matches:
        return "No known vulnerabilities found."
    lines = [f"Found {len(matches)} vulnerability finding(s):"]
    for m in matches:
        fix = f" -> fix: {', '.join(m.fixed_versions)}" if m.fixed_versions else ""
        lines.append(
            f"  [{m.severity}] {m.vuln_id} | {m.package.name}@{m.package.version} "
            f"({m.package.source}:{m.package.line}){fix}"
        )
        lines.append(f"      {m.summary}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lockaudit",
        description="Zero-dependency OSV.dev lockfile & dependency vulnerability auditor.",
    )
    parser.add_argument("target", nargs="?", default=".", help="Lockfile or directory to scan")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text", help="Output format")
    parser.add_argument("--output", "-o", help="Write output to file instead of stdout")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"error: target does not exist: {target}", file=sys.stderr)
        return 2

    packages = parse_path(target)
    matches = query_osv(packages)

    if args.format == "sarif":
        rendered = dumps_sarif(matches)
    elif args.format == "json":
        rendered = json.dumps(
            [
                {
                    "vuln_id": m.vuln_id,
                    "severity": m.severity,
                    "package": m.package.name,
                    "version": m.package.version,
                    "ecosystem": m.package.ecosystem,
                    "source": m.package.source,
                    "line": m.package.line,
                    "fixed_versions": list(m.fixed_versions),
                    "summary": m.summary,
                    "references": list(m.references),
                }
                for m in matches
            ],
            indent=2,
        )
    else:
        rendered = _format_text(matches)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 1 if matches else 0


if __name__ == "__main__":
    raise SystemExit(main())
