"""Lockfile and manifest parsers for OSV.dev ecosystems."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    ecosystem: str
    source: str
    line: int = 1


_REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]+\])?\s*==\s*([^\s;#]+)"
)


def parse_requirements_txt(path: Path) -> list[Package]:
    packages: list[Package] = []
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://")):
            continue
        m = _REQ_LINE_RE.match(line)
        if m:
            packages.append(
                Package(
                    name=m.group(1),
                    version=m.group(2),
                    ecosystem="PyPI",
                    source=str(path),
                    line=idx,
                )
            )
    return packages


def parse_package_lock_json(path: Path) -> list[Package]:
    data = json.loads(path.read_text(encoding="utf-8"))
    packages: list[Package] = []
    seen: set[tuple[str, str]] = set()

    # npm v7+ lockfileVersion 2/3
    if isinstance(data.get("packages"), dict):
        for pkg_path, info in data["packages"].items():
            if not pkg_path or not isinstance(info, dict):
                continue
            version = info.get("version")
            if not version:
                continue
            name = info.get("name") or pkg_path.split("node_modules/")[-1]
            key = (name, version)
            if name and key not in seen:
                seen.add(key)
                packages.append(
                    Package(name=name, version=version, ecosystem="npm", source=str(path))
                )
    # npm lockfileVersion 1 fallback
    elif isinstance(data.get("dependencies"), dict):
        def _walk(deps: dict) -> None:
            for name, info in deps.items():
                if not isinstance(info, dict):
                    continue
                version = info.get("version")
                if version and (name, version) not in seen:
                    seen.add((name, version))
                    packages.append(
                        Package(name=name, version=version, ecosystem="npm", source=str(path))
                    )
                if isinstance(info.get("dependencies"), dict):
                    _walk(info["dependencies"])

        _walk(data["dependencies"])

    return packages


def parse_cargo_lock(path: Path) -> list[Package]:
    packages: list[Package] = []
    current_name: str | None = None
    current_version: str | None = None
    in_pkg = False

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line == "[[package]]":
            if in_pkg and current_name and current_version:
                packages.append(
                    Package(
                        name=current_name,
                        version=current_version,
                        ecosystem="crates.io",
                        source=str(path),
                    )
                )
            in_pkg = True
            current_name = None
            current_version = None
            continue
        if not in_pkg:
            continue
        if line.startswith("name = "):
            current_name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("version = "):
            current_version = line.split("=", 1)[1].strip().strip('"')

    if in_pkg and current_name and current_version:
        packages.append(
            Package(
                name=current_name,
                version=current_version,
                ecosystem="crates.io",
                source=str(path),
            )
        )
    return packages


def parse_go_sum(path: Path) -> list[Package]:
    packages: list[Package] = []
    seen: set[tuple[str, str]] = set()
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        parts = raw.strip().split()
        if len(parts) < 2:
            continue
        name = parts[0]
        version = parts[1].split("/go.mod")[0].lstrip("v")
        key = (name, version)
        if name and version and key not in seen:
            seen.add(key)
            packages.append(
                Package(name=name, version=version, ecosystem="Go", source=str(path), line=idx)
            )
    return packages


def parse_poetry_lock(path: Path) -> list[Package]:
    packages: list[Package] = []
    current_name: str | None = None
    current_version: str | None = None
    in_pkg = False

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line == "[[package]]":
            if in_pkg and current_name and current_version:
                packages.append(
                    Package(
                        name=current_name,
                        version=current_version,
                        ecosystem="PyPI",
                        source=str(path),
                    )
                )
            in_pkg = True
            current_name = None
            current_version = None
            continue
        if not in_pkg:
            continue
        if line.startswith("name = "):
            current_name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("version = "):
            current_version = line.split("=", 1)[1].strip().strip('"')

    if in_pkg and current_name and current_version:
        packages.append(
            Package(
                name=current_name,
                version=current_version,
                ecosystem="PyPI",
                source=str(path),
            )
        )
    return packages




def parse_composer_lock(path: Path) -> list[Package]:
    data = json.loads(path.read_text(encoding="utf-8"))
    packages: list[Package] = []
    seen: set[tuple[str, str]] = set()
    for section in ("packages", "packages-dev"):
        entries = data.get(section)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            version = entry.get("version")
            if not name or not version:
                continue
            clean_ver = str(version).lstrip("v")
            key = (name, clean_ver)
            if key not in seen:
                seen.add(key)
                packages.append(
                    Package(
                        name=name,
                        version=clean_ver,
                        ecosystem="Packagist",
                        source=str(path),
                    )
                )
    return packages



_GEM_SPEC_RE = re.compile(r"^    ([A-Za-z0-9_.-]+)\s+\(([^)\s]+)\)\s*$")


def parse_gemfile_lock(path: Path) -> list[Package]:
    packages: list[Package] = []
    seen: set[tuple[str, str]] = set()
    in_gem_section = False
    in_specs = False

    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw.strip()
        if not raw.startswith(" ") and stripped:
            in_gem_section = stripped == "GEM"
            in_specs = False
            continue
        if not in_gem_section:
            continue
        if raw == "  specs:":
            in_specs = True
            continue
        if in_specs:
            if raw.startswith("  ") and not raw.startswith("    ") and stripped:
                in_specs = False
                continue
            m = _GEM_SPEC_RE.match(raw)
            if m:
                name, version = m.group(1), m.group(2)
                if (name, version) not in seen:
                    seen.add((name, version))
                    packages.append(
                        Package(
                            name=name,
                            version=version,
                            ecosystem="RubyGems",
                            source=str(path),
                            line=idx,
                        )
                    )
    return packages



def parse_yarn_lock(path: Path) -> list[Package]:
    """Parse yarn.lock (v1 classic) into npm Package records."""
    packages: list[Package] = []
    seen: set[tuple[str, str]] = set()
    current_name: str | None = None
    current_line: int | None = None

    for idx, raw_line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw_line.startswith((" ", "\t")) and stripped.endswith(":"):
            header = stripped[:-1].strip()
            first_spec = header.split(",", 1)[0].strip().strip('"').strip("'")
            if "@" in first_spec[1:]:
                current_name = first_spec.rsplit("@", 1)[0]
                current_line = idx
            else:
                current_name = None
                current_line = None
        elif current_name and stripped.startswith("version "):
            ver_part = stripped[len("version "):].strip().strip('"').strip("'")
            if ver_part and (current_name, ver_part) not in seen:
                seen.add((current_name, ver_part))
                packages.append(
                    Package(
                        name=current_name,
                        version=ver_part,
                        ecosystem="npm",
                        source=str(path),
                        line=current_line,
                    )
                )
            current_name = None
            current_line = None

    return packages



def parse_pnpm_lock(path: Path) -> list[Package]:
    """Parse pnpm-lock.yaml (v5/v6/v9 packages: section) without external YAML deps."""
    pkgs: list[Package] = []
    seen: set[tuple[str, str]] = set()
    in_packages = False
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            in_packages = stripped == "packages:"
            continue
        if not in_packages or indent != 2 or not stripped.endswith(":"):
            continue
        key = stripped[:-1].strip().strip(chr(34) + chr(39))
        if not key:
            continue
        # Strip peer dependency suffixes like (react@18.0.0) or _peer
        if "(" in key:
            key = key.split("(", 1)[0]
        key = key.lstrip("/")
        name = ""
        version = ""
        if "@" in key:
            # v6/v9 format: pkg@1.2.3 or @scope/pkg@1.2.3
            idx = key.rfind("@")
            if idx > 0:
                name, version = key[:idx], key[idx + 1 :]
        elif "/" in key:
            # v5 format: pkg/1.2.3 or @scope/pkg/1.2.3
            parts = key.rsplit("/", 1)
            if len(parts) == 2:
                name, version = parts[0], parts[1]
        if name and version and (name, version) not in seen:
            seen.add((name, version))
            pkgs.append(Package(name=name, version=version, ecosystem="npm", source=str(path)))
    return pkgs



def parse_uv_lock(path: Path) -> list[Package]:
    """Parse uv.lock (TOML with [[package]] entries) into PyPI Package objects."""
    text = path.read_text(encoding="utf-8", errors="replace")
    if not text.strip():
        return []
    import tomllib
    try:
        data = tomllib.loads(text)
    except Exception:
        return []
    packages: list[Package] = []
    seen: set[tuple[str, str]] = set()
    for pkg in data.get("package", []):
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name", "")).strip()
        version = str(pkg.get("version", "")).strip()
        if not name or not version:
            continue
        key = (name.lower(), version)
        if key in seen:
            continue
        seen.add(key)
        packages.append(Package(name=name, version=version, ecosystem="PyPI", source=str(path)))
    return packages




def parse_packages_lock_json(path: Path) -> list[Package]:
    """Parse NuGet packages.lock.json (v1/v2) into Package objects."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []
    deps = data.get("dependencies")
    if not isinstance(deps, dict):
        return []
    pkgs: list[Package] = []
    seen: set[tuple[str, str]] = set()
    for tfm_deps in deps.values():
        if not isinstance(tfm_deps, dict):
            continue
        for name, info in tfm_deps.items():
            if not isinstance(info, dict):
                continue
            ver = info.get("resolved")
            if isinstance(name, str) and isinstance(ver, str) and name and ver:
                key = (name, ver)
                if key not in seen:
                    seen.add(key)
                    pkgs.append(Package(name=name, version=ver, ecosystem="NuGet", source=str(path)))
    return pkgs


def parse_pubspec_lock(path: Path) -> list[Package]:
    """Parse Dart/Flutter pubspec.lock (OSV ecosystem: Pub)."""
    pkgs: list[Package] = []
    in_packages = False
    current_name: str | None = None
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        stripped = raw.strip()
        if indent == 0:
            in_packages = stripped == "packages:"
            current_name = None
            continue
        if not in_packages:
            continue
        if indent == 2 and stripped.endswith(":"):
            current_name = stripped[:-1].strip().strip("'\"")
        elif indent == 4 and current_name and stripped.startswith("version:"):
            ver = stripped.split(":", 1)[1].strip().strip("'\"")
            if ver:
                pkgs.append(Package(name=current_name, version=ver, ecosystem="Pub", source=str(path)))
            current_name = None
    return pkgs


def parse_path(path: Path) -> list[Package]:
    name = path.name
    if name == "requirements.txt" or name.endswith(".txt"):
        return parse_requirements_txt(path)
    if name == "package-lock.json":
        return parse_package_lock_json(path)
    if name == "Cargo.lock":
        return parse_cargo_lock(path)
    if name == "go.sum":
        return parse_go_sum(path)
    if name == "poetry.lock":
        return parse_poetry_lock(path)
    if name == "composer.lock":
        return parse_composer_lock(path)
    if name == "Gemfile.lock":
        return parse_gemfile_lock(path)
    if name == "yarn.lock":
        return parse_yarn_lock(path)
    if name == "pnpm-lock.yaml":
        return parse_pnpm_lock(path)
    if name == "uv.lock":
        return parse_uv_lock(path)
    if name == "packages.lock.json":
        return parse_packages_lock_json(path)
    if name == "pubspec.lock":
        return parse_pubspec_lock(path)
    raise ValueError(f"Unsupported lockfile/manifest: {path}")


def discover_and_parse(paths: Iterable[Path]) -> list[Package]:
    all_pkgs: list[Package] = []
    for p in paths:
        if p.is_dir():
            for fname in ("requirements.txt", "package-lock.json", "Cargo.lock", "go.sum", "poetry.lock", "composer.lock", "Gemfile.lock", "yarn.lock", "pnpm-lock.yaml", "uv.lock", "packages.lock.json", "pubspec.lock"):
                candidate = p / fname
                if candidate.is_file():
                    all_pkgs.extend(parse_path(candidate))
        elif p.is_file():
            all_pkgs.extend(parse_path(p))
        else:
            raise FileNotFoundError(f"Path not found: {p}")
    return all_pkgs
