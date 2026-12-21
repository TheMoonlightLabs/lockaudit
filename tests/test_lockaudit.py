import json
import tempfile
import unittest
from pathlib import Path

from lockaudit.osv import VulnMatch
from lockaudit.parsers import Package, parse_path
from lockaudit.sarif import to_sarif


class TestParsers(unittest.TestCase):
    def test_requirements_txt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "requirements.txt"
            p.write_text("requests==2.31.0\n# comment\nflask>=2.0.0\nurllib3==1.26.5 ; python_version < '3.12'\n")
            pkgs = parse_path(p)
            self.assertEqual(len(pkgs), 2)
            self.assertEqual(pkgs[0].name, "requests")
            self.assertEqual(pkgs[0].version, "2.31.0")
            self.assertEqual(pkgs[0].ecosystem, "PyPI")
            self.assertEqual(pkgs[1].name, "urllib3")
            self.assertEqual(pkgs[1].version, "1.26.5")

    def test_package_lock_json_v2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "package-lock.json"
            data = {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app", "version": "1.0.0"},
                    "node_modules/lodash": {"version": "4.17.20"},
                    "node_modules/@babel/core": {"version": "7.22.0"},
                },
            }
            p.write_text(json.dumps(data))
            pkgs = parse_path(p)
            self.assertEqual(len(pkgs), 2)
            names = {pkg.name: pkg.version for pkg in pkgs}
            self.assertEqual(names["lodash"], "4.17.20")
            self.assertEqual(names["@babel/core"], "7.22.0")

    def test_cargo_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "Cargo.lock"
            p.write_text('[[package]]\nname = "serde"\nversion = "1.0.190"\n')
            pkgs = parse_path(p)
            self.assertEqual(len(pkgs), 1)
            self.assertEqual(pkgs[0].ecosystem, "crates.io")
            self.assertEqual(pkgs[0].name, "serde")
            self.assertEqual(pkgs[0].version, "1.0.190")

    def test_go_sum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "go.sum"
            p.write_text(
                "golang.org/x/net v0.17.0 h1:abc=\n"
                "golang.org/x/net v0.17.0/go.mod h1:def=\n"
            )
            pkgs = parse_path(p)
            self.assertEqual(len(pkgs), 1)
            self.assertEqual(pkgs[0].ecosystem, "Go")
            self.assertEqual(pkgs[0].name, "golang.org/x/net")
            self.assertEqual(pkgs[0].version, "0.17.0")


class TestSarif(unittest.TestCase):
    def test_to_sarif_structure(self) -> None:
        pkg = Package(ecosystem="PyPI", name="requests", version="2.31.0", source="requirements.txt", line=1)
        match = VulnMatch(
            package=pkg,
            vuln_id="GHSA-j8r2-6x86-q33q",
            summary="Requests proxy-authorization header leak",
            severity="MEDIUM",
            fixed_versions=("2.32.0",),
            aliases=("CVE-2024-35195",),
            references=("https://osv.dev/vulnerability/GHSA-j8r2-6x86-q33q",),
        )
        sarif = to_sarif([match])
        self.assertEqual(sarif["version"], "2.1.0")
        runs = sarif["runs"]
        self.assertEqual(len(runs), 1)
        self.assertEqual(len(runs[0]["results"]), 1)
        self.assertEqual(runs[0]["results"][0]["ruleId"], "GHSA-j8r2-6x86-q33q")


if __name__ == "__main__":
    unittest.main()
