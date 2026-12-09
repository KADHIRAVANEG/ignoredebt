# Verification — December 9, 2026

## Review-only patch increment

- **213 pytest tests pass** locally, including 35 new patch tests. Git applies generated diffs only in disposable test directories to confirm exact candidate bytes.
- Strict mypy passes for 20 source files; Ruff lint/format and Git whitespace checks pass.
- Covered surrounding comments, Unicode, CRLF, multiline scalars, no final newline, removing all rules, scoped duplicates, stale/missing evidence, source-digest mismatch, concurrent source edits, ownership conflicts, artifact tampering, and output overwrite refusal.
- Source distribution and wheel build offline. A clean installed wheel, invoked outside the checkout, generated a bundle from stored real Trivy evidence, verified the intact bundle, and rejected a stale temporary source. Original input bytes remained unchanged.
- Generation and verification never apply edits to input files. Unsupported layouts and incomplete evidence are refused; owned removals require manual paired-file review.
- Bundle verification establishes source/patch consistency only. Evidence authenticity/freshness and hostile-filesystem race resistance are not claimed. See [PATCHES.md](PATCHES.md).

## Expiry and ownership increment

- **178 pytest tests pass** locally on Python 3.12, including fixed UTC boundary/offset cases, expired-but-matched rules, incomplete-evidence precedence, scoped ownership identity, stale/ambiguous keys, unsafe metadata, and all report formats.
- Strict mypy passes for 19 source files; Ruff lint/format and Git whitespace checks pass.
- Source distribution and wheel build offline using cached dependencies. A fresh installed wheel, invoked from outside the checkout, shows STILL_MATCHED plus expired/overdue lifecycle flags with exit 1 in JSON, terminal, and Markdown. Input bytes remain unchanged.
- JSON output intentionally moves to schema 2; input manifest and ownership sidecar schemas stay at 1. Golden outputs cover unchanged and lifecycle-enabled runs.
- Expiry uses pinned Trivy source semantics (strictly after midnight UTC for date-only values); no new live image scan or authentication of owner/risk acceptance is claimed.
- Runnable example, compatibility/migration notes, and limits are documented in [EXCEPTIONS.md](EXCEPTIONS.md). Hosted results for this increment are checked separately after pushing.

## Scoped matching increment

- 122 pytest tests pass locally on Python 3.12, including 42 captured upstream-oracle comparisons, unsupported/malformed scope cases, duplicate IDs, bounded globs, and combined scopes against an actual image report.
- All 42 expected scope outcomes were independently rechecked with the real Trivy 0.77.0 `convert --ignorefile` command. This is a behavioral comparison, not a new image scan.
- Strict mypy passes for 18 source files; Ruff lint/format and Git whitespace checks pass.
- The wheel built successfully using cached dependencies after a PyPI timeout. A clean installed wheel reviewed combined PURL/path rules against actual image evidence from outside the checkout: matching scope exited 0 and nonmatching scope exited 1.
- Documentation links/code fences and Git whitespace checks passed.
- Supported PURL types and glob subset, missing-PURL behavior, and remaining limits are documented in [SCOPES.md](SCOPES.md).

## Prior real-scanner increment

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
