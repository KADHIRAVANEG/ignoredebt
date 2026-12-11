# Supply Chain Risk Report — `ignoredebt`

**Scanned:** `/home/kadhir/Projects/ignoredebt`  
**Commit:** `72f48e0c7406`  
**Manifests read:** `pyproject.toml`, `uv.lock`  
**Scanned at:** 2026-12-11T09:48:47+00:00  
**Direct dependencies:** 7 (PyPI 7)

## Summary

- **No known advisory affects any of the 7 direct dependencies**, checked at the versions this project resolves.
- No known advisory affects any of the 21 registry-verified transitive packages at their locked versions.
- 0 of 7 dependencies carry at least one finding, 0 of which reach production.
- Weakest coverage: **Install-time script execution**, established for 0 of 7; the Coverage section lists every criterion.

## Production dependencies

3 dependencies are declared as runtime dependencies and ship in the built artifact. Advisory status is given for every one, clean or not.

| Dependency | Version | Advisories | Other findings |
|---|---|---|---|
| `packageurl-python` | 0.17.6 | none known | — |
| `ruamel-yaml` | 0.18.17 | none known | — |
| `typer` | 0.29.3 | none known | — |

## Findings

No dependency was flagged on these criteria.

## Upstream repository and CI hygiene — OpenSSF Scorecard

These criteria describe each dependency's own repository, not the audited
project. Remediation, where any exists, is upstream.

No dependency was flagged on these criteria.

## Transitive advisories

No known advisory affects any of the 21 registry-verified packages beyond the direct set (resolved by `uv.lock`), at the locked versions. Only advisories were checked at this depth; every other criterion in this report describes direct dependencies only.

## Informational

Measured, not flagged.

- **CI token permissions**: median 9/10 across 3 scored dependencies; 1 score below 6. Not flagged — this measures whether CI workflows declare least-privilege tokens, which tracks project maturity rather than the likelihood of malicious code being published.
- **Changes reviewed by a second person**: median 9/10 across 3 scored dependencies; 1 score below 6. Not flagged — this measures the share of recent commits reviewed by a second person, which is low for most small single-maintainer projects and largely restates publisher concentration.
- **Publish provenance**: not determinable for any dependency in this project.
- **Security policy published**: 5 of 6 publish a security policy.
  Without: `packageurl-python`
- **Download volume**: not determinable for any dependency in this project.

## Coverage

What was and was not measured, per criterion.

| Criterion | Tier | Assessed | Flagged | Not assessable |
|---|---|---|---|---|
| Known advisories | A | 7/7 | 0 | 0 |
| Deprecated or yanked | A | 7/7 | 0 | 0 |
| Repository archived | A | 6/7 | 0 | 1 |
| Maintenance activity | A | 6/7 | 0 | 1 |
| Publisher concentration | B | 0/7 | 0 | 7 |
| Install-time script execution | B | 0/7 | 0 | 7 |
| Dangerous CI workflow | scorecard | 3/7 | 0 | 4 |
| CI token permissions | scorecard | 3/7 | 0 | 4 |
| Checked-in binaries | scorecard | 3/7 | 0 | 4 |
| Changes reviewed by a second person | scorecard | 3/7 | 0 | 4 |
| Publish provenance | info | 0/7 | 0 | 7 |
| Security policy published | info | 6/7 | 0 | 1 |
| Download volume | info | 0/7 | 0 | 7 |

## Not assessable

**Repository archived**

- 1 dependency — no source repository could be resolved for this package: `ruamel-yaml`

**Checked-in binaries**

- 3 dependencies — OpenSSF Scorecard has no report for this repository: `packageurl-python`, `ruff`, `typer`
- 1 dependency — no source repository to score: `ruamel-yaml`

**Changes reviewed by a second person**

- 3 dependencies — OpenSSF Scorecard has no report for this repository: `packageurl-python`, `ruff`, `typer`
- 1 dependency — no source repository to score: `ruamel-yaml`

**Dangerous CI workflow**

- 3 dependencies — OpenSSF Scorecard has no report for this repository: `packageurl-python`, `ruff`, `typer`
- 1 dependency — no source repository to score: `ruamel-yaml`

**Download volume**

- 7 dependencies — PyPI's download counters are disabled and return -1: `hatchling`, `mypy`, `packageurl-python`, `pytest`, `ruamel-yaml`, `ruff` and 1 more

**Install-time script execution**

- 7 dependencies — install-time execution depends on whether a wheel or an sdist is installed, which this collector does not determine: `hatchling`, `mypy`, `packageurl-python`, `pytest`, `ruamel-yaml`, `ruff` and 1 more

**Publish provenance**

- 7 dependencies — PyPI publish attestations are not read by this collector: `hatchling`, `mypy`, `packageurl-python`, `pytest`, `ruamel-yaml`, `ruff` and 1 more

**Publisher concentration**

- 7 dependencies — PyPI publishes no upload ACL, so who can publish this package is not observable: `hatchling`, `mypy`, `packageurl-python`, `pytest`, `ruamel-yaml`, `ruff` and 1 more

**Security policy published**

- 1 dependency — no source repository could be resolved for this package: `ruamel-yaml`

**Maintenance activity**

- 1 dependency — no source repository could be resolved for this package: `ruamel-yaml`

**CI token permissions**

- 3 dependencies — OpenSSF Scorecard has no report for this repository: `packageurl-python`, `ruff`, `typer`
- 1 dependency — no source repository to score: `ruamel-yaml`

## Method and caveats

- Optional tooling detected: cargo-audit, npm. Not installed, so not used: bundler-audit, osv-scanner, pip-audit.
- Every criterion except advisories applies to direct dependencies only. The 21 registry-verified packages resolved by uv.lock were checked for known advisories at their locked versions, and for nothing else.
- HTTP sources: 6 fetched, 40 served from cache (oldest 0.1h old), 0 refetched as stale, 0 unavailable offline, 0 errors.
