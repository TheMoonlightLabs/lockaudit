import unittest
from lockaudit.html_report import render_html_report


class TestHtmlReport(unittest.TestCase):
    def test_empty_findings(self):
        html = render_html_report([], target=".")
        self.assertIn("No vulnerabilities found.", html)
        self.assertIn("0 findings", html)

    def test_xss_escaping_and_sorting(self):
        findings = [
            {
                "id": "GHSA-low",
                "package": "pkg-low",
                "version": "1.0.0",
                "ecosystem": "PyPI",
                "severity": "LOW",
                "cvss_score": 2.1,
                "fixed_version": None,
                "summary": "Minor issue",
                "references": ["javascript:alert(1)"],
                "lockfile": "requirements.txt",
                "line": 3,
                "direct": False,
            },
            {
                "id": "GHSA-crit",
                "package": "<script>alert(1)</script>",
                "version": "0.1.0",
                "ecosystem": "npm",
                "severity": "CRITICAL",
                "cvss_score": 9.8,
                "fixed_version": "0.1.1",
                "summary": "Bad <b>bug</b>",
                "references": ["https://osv.dev/vulnerability/GHSA-crit"],
                "lockfile": "package-lock.json",
                "line": None,
                "direct": True,
            },
        ]
        html = render_html_report(findings, target="repo", scanned_lockfiles=["package-lock.json"])
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("javascript:alert(1)", html)
        self.assertIn("https://osv.dev/vulnerability/GHSA-crit", html)
        # Critical should appear before Low
        self.assertLess(html.index("GHSA-crit"), html.index("GHSA-low"))
        self.assertIn("requirements.txt:3", html)


if __name__ == "__main__":
    unittest.main()
