# Supply Chain Risk Report — `ignoredebt`

**Scanned:** `/home/kadhir/Projects/ignoredebt`  
**Commit:** `72f48e0c7406`  
**Manifests read:** `pyproject.toml`, `uv.lock`  
**Scanned at:** 2026-12-11T09:42:24+00:00  
**Direct dependencies:** 6 (PyPI 6)

## Summary

- **1 of 6 dependencies have known advisories.** See the findings below.
- No known advisory affects any of the 19 registry-verified transitive packages at their locked versions.
- 1 of 6 dependencies carry at least one finding, 0 of which reach production.
- Weakest coverage: **Install-time script execution**, established for 0 of 6; the Coverage section lists every criterion.

## Production dependencies

3 dependencies are declared as runtime dependencies and ship in the built artifact. Advisory status is given for every one, clean or not.

| Dependency | Version | Advisories | Other findings |
|---|---|---|---|
| `packageurl-python` | 0.17.6 | none known | — |
| `ruamel-yaml` | 0.18.17 | none known | — |
| `typer` | 0.29.3 | none known | — |

## Findings

### Build-time only

Declared as development dependencies. A compromise here reaches build and CI hosts rather than users of the shipped artifact.

| Dependency | Version | Weekly downloads | Findings |
|---|---|---|---|
| `pytest` | 8.4.2 | — | 2 advisories affect the installed 8.4.2 |

## Upstream repository and CI hygiene — OpenSSF Scorecard

These criteria describe each dependency's own repository, not the audited
project. Remediation, where any exists, is upstream.

No dependency was flagged on these criteria.

## Transitive advisories

No known advisory affects any of the 19 registry-verified packages beyond the direct set (resolved by `uv.lock`), at the locked versions. Only advisories were checked at this depth; every other criterion in this report describes direct dependencies only.

## Informational

Measured, not flagged.

- **CI token permissions**: median 10/10 across 2 scored dependencies; 0 score below 6. Not flagged — this measures whether CI workflows declare least-privilege tokens, which tracks project maturity rather than the likelihood of malicious code being published.
- **Changes reviewed by a second person**: median 10/10 across 2 scored dependencies; 0 score below 6. Not flagged — this measures the share of recent commits reviewed by a second person, which is low for most small single-maintainer projects and largely restates publisher concentration.
- **Publish provenance**: not determinable for any dependency in this project.
- **Security policy published**: 4 of 5 publish a security policy.
  Without: `packageurl-python`
- **Download volume**: not determinable for any dependency in this project.

## Coverage

What was and was not measured, per criterion.

| Criterion | Tier | Assessed | Flagged | Not assessable |
|---|---|---|---|---|
| Known advisories | A | 6/6 | 1 | 0 |
| Deprecated or yanked | A | 6/6 | 0 | 0 |
| Repository archived | A | 5/6 | 0 | 1 |
| Maintenance activity | A | 5/6 | 0 | 1 |
| Publisher concentration | B | 0/6 | 0 | 6 |
| Install-time script execution | B | 0/6 | 0 | 6 |
| Dangerous CI workflow | scorecard | 2/6 | 0 | 4 |
| CI token permissions | scorecard | 2/6 | 0 | 4 |
| Checked-in binaries | scorecard | 2/6 | 0 | 4 |
| Changes reviewed by a second person | scorecard | 2/6 | 0 | 4 |
| Publish provenance | info | 0/6 | 0 | 6 |
| Security policy published | info | 5/6 | 0 | 1 |
| Download volume | info | 0/6 | 0 | 6 |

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

- 6 dependencies — PyPI's download counters are disabled and return -1: `mypy`, `packageurl-python`, `pytest`, `ruamel-yaml`, `ruff`, `typer`

**Install-time script execution**

- 6 dependencies — install-time execution depends on whether a wheel or an sdist is installed, which this collector does not determine: `mypy`, `packageurl-python`, `pytest`, `ruamel-yaml`, `ruff`, `typer`

**Publish provenance**

- 6 dependencies — PyPI publish attestations are not read by this collector: `mypy`, `packageurl-python`, `pytest`, `ruamel-yaml`, `ruff`, `typer`

**Publisher concentration**

- 6 dependencies — PyPI publishes no upload ACL, so who can publish this package is not observable: `mypy`, `packageurl-python`, `pytest`, `ruamel-yaml`, `ruff`, `typer`

**Security policy published**

- 1 dependency — no source repository could be resolved for this package: `ruamel-yaml`

**Maintenance activity**

- 1 dependency — no source repository could be resolved for this package: `ruamel-yaml`

**CI token permissions**

- 3 dependencies — OpenSSF Scorecard has no report for this repository: `packageurl-python`, `ruff`, `typer`
- 1 dependency — no source repository to score: `ruamel-yaml`

## Method and caveats

- Optional tooling detected: cargo-audit, npm. Not installed, so not used: bundler-audit, osv-scanner, pip-audit.
- Every criterion except advisories applies to direct dependencies only. The 19 registry-verified packages resolved by uv.lock were checked for known advisories at their locked versions, and for nothing else.
- HTTP sources: 20 fetched, 6 served from cache (oldest 0.0h old), 0 refetched as stale, 0 unavailable offline, 0 errors.
