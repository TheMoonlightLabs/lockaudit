import json
import tempfile
import unittest
from pathlib import Path

from lockaudit.osv import VulnMatch, query_osv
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

    def test_requirements_txt_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "requirements.txt"
            p.write_text(
                "-r base.txt\n"
                "requests[security,socks]==2.31.0 # inline comment\n"
                "  --hash=sha256:deadbeef\n"
                "click==8.1.7\n"
            )
            pkgs = parse_path(p)
            names = {pkg.name: pkg.version for pkg in pkgs}
            self.assertIn("requests", names)
            self.assertEqual(names["requests"], "2.31.0")
            self.assertEqual(names["click"], "8.1.7")
            self.assertEqual(len(pkgs), 2)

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

    def test_package_lock_json_v1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "package-lock.json"
            data = {
                "lockfileVersion": 1,
                "dependencies": {
                    "minimist": {"version": "1.2.5"},
                    "qs": {"version": "6.5.2"},
                },
            }
            p.write_text(json.dumps(data))
            pkgs = parse_path(p)
            names = {pkg.name: pkg.version for pkg in pkgs}
            self.assertEqual(names["minimist"], "1.2.5")
            self.assertEqual(names["qs"], "6.5.2")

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


    def test_poetry_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "poetry.lock"
            p.write_text('[[package]]\nname = "httpx"\nversion = "0.27.0"\n')
            pkgs = parse_path(p)
            self.assertEqual(len(pkgs), 1)
            self.assertEqual(pkgs[0].ecosystem, "PyPI")
            self.assertEqual(pkgs[0].name, "httpx")
            self.assertEqual(pkgs[0].version, "0.27.0")



    def test_composer_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "composer.lock"
            f.write_text(
                json.dumps({
                    "packages": [
                        {"name": "monolog/monolog", "version": "3.5.0"},
                        {"name": "symfony/http-kernel", "version": "v6.4.3"},
                    ],
                    "packages-dev": [
                        {"name": "phpunit/phpunit", "version": "10.5.10"},
                    ],
                }),
                encoding="utf-8",
            )
            pkgs = parse_path(f)
            self.assertEqual(len(pkgs), 3)
            self.assertEqual(pkgs[0].ecosystem, "Packagist")
            self.assertEqual(pkgs[1].version, "6.4.3")
            self.assertEqual(pkgs[2].name, "phpunit/phpunit")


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

    def test_to_sarif_empty(self) -> None:
        sarif = to_sarif([])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"], [])



    def test_gemfile_lock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "Gemfile.lock"
            p.write_text(
                """GEM
  remote: https://rubygems.org/
  specs:
    actionpack (7.1.3)
      activesupport (= 7.1.3)
    nokogiri (1.16.2-x86_64-linux)
    rack (3.0.9)

PLATFORMS
  x86_64-linux

DEPENDENCIES
  actionpack (~> 7.1)
  nokogiri
""",
                encoding="utf-8",
            )
            pkgs = parse_path(p)
            self.assertEqual(
                [(x.name, x.version, x.ecosystem) for x in pkgs],
                [
                    ("actionpack", "7.1.3", "RubyGems"),
                    ("nokogiri", "1.16.2-x86_64-linux", "RubyGems"),
                    ("rack", "3.0.9", "RubyGems"),
                ],
            )



    def test_yarn_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "yarn.lock"
            p.write_text(
                '# yarn lockfile v1\n\n'
                '"@babel/code-frame@^7.0.0":\n'
                '  version "7.12.11"\n'
                '  resolved "https://registry.yarnpkg.com/@babel/code-frame/-/code-frame-7.12.11.tgz"\n\n'
                'lodash@^4.17.20, lodash@^4.17.21:\n'
                '  version "4.17.21"\n',
                encoding="utf-8",
            )
            pkgs = parse_path(p)
            self.assertEqual(len(pkgs), 2)
            self.assertEqual((pkgs[0].name, pkgs[0].version, pkgs[0].ecosystem), ("@babel/code-frame", "7.12.11", "npm"))
            self.assertEqual((pkgs[1].name, pkgs[1].version, pkgs[1].ecosystem), ("lodash", "4.17.21", "npm"))

    def test_pnpm_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "pnpm-lock.yaml"
            p.write_text(
                "lockfileVersion: '6.0'\n\n"
                "packages:\n\n"
                "  /@babel/code-frame@7.12.11:\n"
                "    resolution: {integrity: sha512-xxx}\n\n"
                "  lodash@4.17.21:\n"
                "    resolution: {integrity: sha512-yyy}\n\n"
                "  /chalk/4.1.2:\n"
                "    resolution: {integrity: sha512-zzz}\n",
                encoding="utf-8",
            )
            pkgs = parse_path(p)
            self.assertEqual(len(pkgs), 3)
            self.assertEqual((pkgs[0].name, pkgs[0].version, pkgs[0].ecosystem), ("@babel/code-frame", "7.12.11", "npm"))
            self.assertEqual((pkgs[1].name, pkgs[1].version, pkgs[1].ecosystem), ("lodash", "4.17.21", "npm"))
            self.assertEqual((pkgs[2].name, pkgs[2].version, pkgs[2].ecosystem), ("chalk", "4.1.2", "npm"))


class TestOsv(unittest.TestCase):
    def test_query_osv_empty(self) -> None:
        self.assertEqual(query_osv([]), [])



    def test_uv_lock(self):
        content = """version = 1
requires-python = ">=3.11"

[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "urllib3"
version = "2.2.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "requests"
version = "2.31.0"
"""
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "uv.lock"
            f.write_text(content, encoding="utf-8")
            pkgs = parse_path(f)
            self.assertEqual([(x.name, x.version, x.ecosystem) for x in pkgs], [
                ("requests", "2.31.0", "PyPI"),
                ("urllib3", "2.2.1", "PyPI"),
            ])



    def test_packages_lock_json(self):
        content = """{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Newtonsoft.Json": {
        "type": "Direct",
        "requested": "[13.0.3, )",
        "resolved": "13.0.3"
      },
      "Serilog": {
        "type": "Transitive",
        "resolved": "3.1.1"
      }
    },
    "net6.0": {
      "Newtonsoft.Json": {
        "type": "Direct",
        "resolved": "13.0.3"
      }
    }
  }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "packages.lock.json"
            f.write_text(content, encoding="utf-8")
            pkgs = parse_path(f)
            self.assertEqual([(x.name, x.version, x.ecosystem) for x in pkgs], [
                ("Newtonsoft.Json", "13.0.3", "NuGet"),
                ("Serilog", "3.1.1", "NuGet"),
            ])



    def test_pubspec_lock(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "pubspec.lock"
            p.write_text(
                """# Generated by pub
packages:
  async:
    dependency: transitive
    source: hosted
    version: "2.11.0"
  http:
    dependency: "direct main"
    source: hosted
    version: "1.2.1"
sdks:
  dart: ">=3.0.0 <4.0.0"
""",
                encoding="utf-8",
            )
            pkgs = parse_path(p)
            self.assertEqual(len(pkgs), 2)
            self.assertEqual(pkgs[0].name, "async")
            self.assertEqual(pkgs[0].version, "2.11.0")
            self.assertEqual(pkgs[0].ecosystem, "Pub")
            self.assertEqual(pkgs[1].name, "http")
            self.assertEqual(pkgs[1].version, "1.2.1")



    def test_uv_lock_malformed_and_local_packages(self) -> None:
        from lockaudit.parsers import parse_uv_lock
        with tempfile.TemporaryDirectory() as td:
            malformed = Path(td) / "uv.lock"
            malformed.write_text("package = 123\n", encoding="utf-8")
            self.assertEqual(parse_uv_lock(malformed), [])

            local_uv = Path(td) / "uv_local.lock"
            local_uv.write_text(
                """
[[package]]
name = "my-local-app"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "my-editable"
version = "0.2.0"
source = { editable = "../lib" }

[[package]]
name = "req