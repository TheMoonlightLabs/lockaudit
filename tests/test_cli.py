"""Unit tests for lockaudit.cli."""

import json
import tempfile
import unittest
from pathlib import Path

from lockaudit.cli import exceeds_threshold, format_table, main

SAMPLE_FINDINGS = [
    {
        "id": "GHSA-1234-5678",
        "package": "requests",
        "ecosystem": "PyPI",
        "version": "2.25.0",
        "fixed_version": "2.31.0",
        "severity": "HIGH",
        "cvss_score": 7.5,
        "summary": "Unintended leak of Proxy-Authorization header",
        "lockfile": "requirements.txt",
        "line": 12,
        "direct": True,
    },
    {
        "id": "GHSA-9999-0000",
        "package": "lodash",
        "ecosystem": "npm",
        "version": "4.17.20",
        "fixed_version": "4.17.21",
        "severity": "CRITICAL",
        "cvss_score": 9.8,
        "summary": "Command injection in lodash",
        "lockfile": "package-lock.json",
        "line": None,
        "direct": False,
    },
]


class TestCli(unittest.TestCase):
    def test_format_table_sorts_by_severity(self) -> None:
        table = format_table(SAMPLE_FINDINGS, color=False)
        self.assertIn("CRITICAL", table)
        self.assertIn("Total: 2 findings (1 critical, 1 high)", table)
        self.assertLess(table.index("GHSA-9999-0000"), table.index("GHSA-1234-5678"))

    def test_exceeds_threshold(self) -> None:
        self.assertTrue(exceeds_threshold(SAMPLE_FINDINGS, "high"))
        self.assertTrue(exceeds_threshold(SAMPLE_FINDINGS, "critical"))
        self.assertFalse(exceeds_threshold(SAMPLE_FINDINGS, "none"))

    def test_main_json_and_html_output_file(self) -> None:
        def fake_scan(_target: Path):
            return SAMPLE_FINDINGS, {"scanned_files": 2}

        with tempfile.TemporaryDirectory() as tmpdir:
            json_out = Path(tmpdir) / "out.json"
            rc = main(
                ["scan", tmpdir, "--format", "json", "-o", str(json_out), "--fail-on", "none", "-q"],
                scan_fn=fake_scan,
            )
            self.assertEqual(rc, 0)
            data = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(len(data["findings"]), 2)

            html_out = Path(tmpdir) / "report.html"
            rc_fail = main(
                ["scan", tmpdir, "--format", "html", "-o", str(html_out), "--fail-on", "high", "-q"],
                scan_fn=fake_scan,
            )
            self.assertEqual(rc_fail, 1)
            self.assertIn("<!DOCTYPE html>", html_out.read_text(encoding="utf-8"))

    def test_main_missing_path_returns_2(self) -> None:
        rc = main(["scan", "/nonexistent/path/for/lockaudit"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
