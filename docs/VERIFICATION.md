# Local verification — December 9, 2026

This increment extends the existing MVP on `feat/evidence-hardening`, based on `develop`.

Observed locally on Python 3.12:

- 42 pytest tests passed, including four fixture cases and three golden report formats.
- Strict mypy passed for 16 source files.
- Ruff lint and formatting checks passed.
- Source distribution and wheel built with `uv build`.
- Wheel installed into a separate virtual environment; all four fixture cases ran from outside the checkout with expected exit codes 0, 1, 2, 2.
- Git whitespace check passed.

New regression coverage includes malformed findings, missing report collections, duplicate keys, deep/aliased YAML, actual source lines, missing filter assertion, invalid scanner/database claims, future/naive timestamps, partial coverage with a known match, mixed database contexts, safe presentation escaping, and producer overwrite refusal.

## Limits

These are synthetic scanner fixtures and local results. Hosted CI, real Trivy scans, independent adoption, Python 3.11 execution, container builds, and registry publication were not verified in this run. No external release was published.

Producer metadata is an unsigned caller assertion. `produce` records the current time and caller-supplied context; it does not execute or authenticate the scan. Files must remain stable during checking. Full effective filter-setting verification and platform binding remain future work.

PURL, path, and expiry semantics are deliberately unsupported by the CLI until implemented faithfully. Passing the supported ID-only review does not prove vulnerability remediation or that an omitted target is safe.
