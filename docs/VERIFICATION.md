# Verification — December 9, 2026

## Current increment

Observed locally on Python 3.12:

- **56 pytest tests passed**, including nine offline regressions over raw real Trivy reports and five producer contract tests.
- Strict mypy passed for 17 source files.
- Ruff lint/format passed for source, scripts, and tests.
- Source distribution and wheel built successfully; wheel installed in a clean environment.
- Installed wheel reviewed both committed real reports (matched, exit 0) and the newer report alone (unmatched, exit 1), from outside the checkout.
- The actual `ignoredebt scan` CLI performed an additional fresh pinned-image scan; installed wheel reviewed its output successfully.
- Git whitespace and documentation-link checks passed.

## Real scanner execution

Trivy 0.77.0 inspected two digest-pinned Alpine images for Linux amd64 with its December 9 database. Older image: 22 unique advisory IDs. Newer image: 14 unique advisory IDs. The real old-only `CVE-2022-48174` remained matched in the full matrix and became a review candidate only when the declared scope was the newer image alone.

The suite additionally rejects missing, tampered, wrong-platform, filtered-settings, wrong-image, and stale evidence. It does not modify raw committed reports during replay.

See [REAL_TRIVY.md](REAL_TRIVY.md) for exact image, binary, database, and report identities and reproducible commands. Real scans were executed in this session; offline regressions reuse those captured results and are labeled accordingly.

## Earlier increment

The prior evidence-hardening increment had 42 passing tests and a clean installed-wheel run over four synthetic cases. That work is included here rather than replaced.

## Limits

Live scanning exercised Linux amd64 public images only. Arm64, private registries, production application images, race-resistant filesystem snapshotting, dependency auditing, and independent maintainer adoption remain unverified. Producer metadata is unsigned. A passing review is about scanner-observed matches within declared coverage, not universal remediation or authenticated provenance.

Hosted [CI run 48247084128](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/48247084128) passed on Python 3.11 and 3.12 for source merge `ce0c7c7`, including tests, lint, formatting, strict types, wheel build, and clean installation. The manual live-scanner workflow is provided for repeat capture, not silently dispatched as a release. No PyPI, GHCR, Marketplace, AUR package, or version tag was published by this increment.
