# lockaudit

Zero-dependency OSV.dev dependency vulnerability auditor for `requirements.txt`, `package-lock.json`, `Cargo.lock`, and `go.sum` with SARIF 2.1.0 output.

## Quickstart

```bash
python3 -m lockaudit.cli --format sarif .
```
