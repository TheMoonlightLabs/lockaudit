"""Zero-dependency OSV.dev API client using Python stdlib."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from .parsers import Package

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
DEFAULT_TIMEOUT_S = 15
BATCH_SIZE = 100


@dataclass(frozen=True)
class VulnMatch:
    package: Package
    vuln_id: str
    summary: str
    severity: str
    fixed_versions: tuple[str, ...]
    references: tuple[str, ...]
    aliases: tuple[str, ...]


def _extract_severity(vuln: dict[str, Any]) -> str:
    db_spec = vuln.get("database_specific") or {}
    if isinstance(db_spec, dict) and db_spec.get("severity"):
        return str(db_spec["severity"]).upper()
    for sev in vuln.get("severity") or []:
        score = str(sev.get("score", ""))
        if "CVSS:3" in score:
            return "HIGH"
    return "MEDIUM"


def _extract_fixed_versions(vuln: dict[str, Any], pkg_name: str) -> tuple[str, ...]:
    fixed: list[str] = []
    for affected in vuln.get("affected") or []:
        pkg = affected.get("package") or {}
        if pkg.get("name", "").lower() != pkg_name.lower():
            continue
        for rng in affected.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev and ev["fixed"] not in fixed:
                    fixed.append(str(ev["fixed"]))
    return tuple(fixed)


def _post_json(url: str, payload: dict[str, Any], timeout: int = DEFAULT_TIMEOUT_S) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _get_json(url: str, timeout: int = DEFAULT_TIMEOUT_S) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def query_osv(packages: list[Package], timeout: int = DEFAULT_TIMEOUT_S) -> list[VulnMatch]:
    """Query OSV.dev in batches and hydrate vulnerability details."""
    if not packages:
        return []

    raw_hits: list[tuple[Package, str]] = []
    for i in range(0, len(packages), BATCH_SIZE):
        chunk = packages[i : i + BATCH_SIZE]
        queries = [
            {"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version}
            for p in chunk
        ]
        res = _post_json(OSV_BATCH_URL, {"queries": queries}, timeout=timeout)
        results = res.get("results") or []
        for pkg, item in zip(chunk, results):
            for v in item.get("vulns") or []:
                vid = v.get("id")
                if vid:
                    raw_hits.append((pkg, vid))

    vuln_cache: dict[str, dict[str, Any]] = {}
    matches: list[VulnMatch] = []
    for pkg, vid in raw_hits:
        if vid not in vuln_cache:
            vuln_cache[vid] = _get_json(OSV_VULN_URL.format(vuln_id=vid), timeout=timeout)
        v = vuln_cache[vid]
        refs = tuple(r.get("url", "") for r in (v.get("references") or []) if r.get("url"))[:5]
        aliases = tuple(str(a) for a in (v.get("aliases") or []))
        matches.append(
            VulnMatch(
                package=pkg,
                vuln_id=vid,
                summary=str(v.get("summary") or v.get("details") or "No summary provided")[:240],
                severity=_extract_severity(v),
                fixed_versions=_extract_fixed_versions(v, pkg.name),
                references=refs,
                aliases=aliases,
            )
        )
    return matches
