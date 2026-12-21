"""SARIF 2.1.0 formatter for lockaudit findings."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .osv import VulnMatch

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"


def _sarif_level(severity: str) -> str:
    sev = severity.upper()
    if sev in ("CRITICAL", "HIGH"):
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def to_sarif(matches: list[VulnMatch]) -> dict[str, Any]:
    """Convert VulnMatch findings into a SARIF 2.1.0 log dict."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for m in matches:
        if m.vuln_id not in rules_by_id:
            help_uri = m.references[0] if m.references else f"https://osv.dev/vulnerability/{m.vuln_id}"
            rules_by_id[m.vuln_id] = {
                "id": m.vuln_id,
                "name": m.vuln_id,
                "shortDescription": {"text": m.summary[:120]},
                "helpUri": help_uri,
                "properties": {
                    "tags": ["security", "dependency", m.package.ecosystem.lower()],
                    "severity": m.severity,
                },
            }

        fix_hint = f" Upgrade to: {', '.join(m.fixed_versions)}." if m.fixed_versions else ""
        msg = (
            f"{m.package.name}@{m.package.version} ({m.package.ecosystem}) "
            f"is affected by {m.vuln_id} [{m.severity}]. {m.summary}{fix_hint}"
        )
        results.append(
            {
                "ruleId": m.vuln_id,
                "level": _sarif_level(m.severity),
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": m.package.source},
                            "region": {"startLine": max(1, m.package.line)},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "lockaudit",
                        "version": __version__,
                        "informationUri": "https://github.com/TheMoonlightLabs/lockaudit",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def dumps_sarif(matches: list[VulnMatch], indent: int = 2) -> str:
    return json.dumps(to_sarif(matches), indent=indent)
