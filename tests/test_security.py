"""Security and adversarial input tests for lockaudit parsers."""
import json
import tempfile
import unittest
from pathlib import Path

from lockaudit.parsers import (
    parse_cargo_lock,
    parse_go_sum,
    parse_package_lock_json,
    parse_path,
    parse_poetry_lock,
    parse_requirements_txt,
)


class TestSecurityAndAdversarialInputs(unittest.TestCase):
    def _write(self, tmpdir: str, name: str, content: str) -> Path:
        p = Path(tmpdir) / name
        p.write_text(content, encoding="utf-8")
        return p

    def test_malformed_json_package_lock(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._write(d, "package-lock.json", "{not valid json")
            with self.assertRaises(json.JSONDecodeError):
                parse_package_lock_json(p)

    def test_empty_inputs_return_empty_lists(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(parse_requirements_txt(self._write(d, "requirements.txt", "")), [])
            self.assertEqual(parse_requirements_txt(self._write(d, "req2.txt", "   \n# comment\n")), [])
            self.assertEqual(parse_package_lock_json(self._write(d, "package-lock.json", "{}")), [])
            self.assertEqual(parse_cargo_lock(self._write(d, "Cargo.lock", "")), [])
            self.assertEqual(parse_go_sum(self._write(d, "go.sum", "")), [])
            self.assertEqual(parse_poetry_lock(self._write(d, "poetry.lock", "")), [])

    def test_null_bytes_and_injection_in_requirements(self):
        with tempfile.TemporaryDirectory() as d:
            payload = "requests==2.31.0\x00\n; rm -rf /\nflask==3.0.0\r\n"
            pkgs = parse_requirements_txt(self._write(d, "requirements.txt", payload))
            names = [p.name for p in pkgs]
            self.assertIn("flask", names)
            self.assertFalse(any("rm -rf" in n for n in names))

    def test_path_traversal_in_package_lock(self):
        with tempfile.TemporaryDirectory() as d:
            payload = json.dumps({
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "root", "version": "1.0.0"},
                    "node_modules/../../etc/passwd": {"version": "1.0.0"},
                    "node_modules/lodash": {"version": "4.17.20"},
                },
            })
            pkgs = parse_package_lock_json(self._write(d, "package-lock.json", payload))
            self.assertTrue(any(p.name == "lodash" and p.version == "4.17.20" for p in pkgs))

    def test_malformed_cargo_and_poetry_toml(self):
        with tempfile.TemporaryDirectory() as d:
            bad_toml = '[[package]]\nname = "unclosed\nversion = 123\n[[package]]\n'
            cargo_pkgs = parse_cargo_lock(self._write(d, "Cargo.lock", bad_toml))
            poetry_pkgs = parse_poetry_lock(self._write(d, "poetry.lock", bad_toml))
            self.assertIsInstance(cargo_pkgs, list)
            self.assertIsInstance(poetry_pkgs, list)

    def test_oversized_requirements_file(self):
        with tempfile.TemporaryDirectory() as d:
            lines = [f"pkg-{i}==1.0.{i}" for i in range(5000)]
            pkgs = parse_requirements_txt(self._write(d, "requirements.txt", "\n".join(lines)))
            self.assertEqual(len(pkgs), 5000)

    def test_unsupported_filename_returns_empty_or_raises(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._write(d, "unknown.lock", "foo==1.0.0\n")
            try:
                res = parse_path(p)
                self.assertEqual(res, [])
            except ValueError:
                pass


if __name__ == "__main__":
    unittest.main()
