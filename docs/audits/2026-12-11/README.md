# Dependency audit — December 11, 2026

The supply-chain-risk-auditor collector inspected `pyproject.toml` and `uv.lock` at base commit `72f48e0c7406` plus the production-readiness working-tree dependency changes. The generated report records the base HEAD, not a claim that the changes were already committed. [REPORT.md](REPORT.md) and [findings.json](findings.json) retain the final measured results; [BEFORE.md](BEFORE.md) retains the initial findings.

## Finding and remediation

The initial resolution contained development dependency pytest 8.4.2. The collector returned GHSA-6w46-j5rx-g56g and PYSEC-2026-1845, both aliases of CVE-2025-71176, concerning temporary-directory handling. OSV records identify 9.0.3 as the fixed version. The development requirement now excludes affected versions (`>=9.0.3,<10`), and `uv.lock` resolves pytest 9.2.0. Hatchling 1.33.0 and its build dependencies are locked in the development environment for builds without isolated resolution.

Final collector results: no known advisory affects any of the 7 direct dependencies or the 21 registry-verified transitive packages at the checked locked versions. Coverage remains partial: publisher concentration, install-time script execution, and provenance are unassessable for these PyPI packages; repository metadata and Scorecard coverage vary by dependency. The complete coverage table remains in the report. No findings does not establish that dependencies are safe.

An independent pip-audit 2.10.1 pass over the full exported locked requirements returned no known vulnerabilities; [pip-audit.json](pip-audit.json) records the evaluated environment. Platform markers mean environment-specific audit coverage; CI repeats on supported Python 3.11/3.12 Linux. Registry data and advisories can change after this audit. The collector did not execute dependency source, assess license compliance, or establish publisher ACLs.

## Reproduce

```sh
uv run /path/to/supply-chain-risk-auditor/scripts/collect.py . --json /tmp/ignoredebt-findings.json
uv run /path/to/supply-chain-risk-auditor/scripts/render.py /tmp/ignoredebt-findings.json --out /tmp/ignoredebt-report.md
uvx --from pip-audit==2.10.1 pip-audit --disable-pip --no-deps -r requirements/development.txt --format json -o /tmp/ignoredebt-pip-audit.json
```

The local pip-audit invocation required `--cache-dir /tmp/ignoredebt-audit-cache` because platformdirs rejected the workstation home-directory permissions. The audit then completed successfully. No package installation was needed for pip-audit's target dependency analysis.

Sources: [OSV GHSA record](https://osv.dev/vulnerability/GHSA-6w46-j5rx-g56g), [OSV PYSEC record](https://osv.dev/vulnerability/PYSEC-2026-1845). GitHub private vulnerability reporting is [available for public repositories](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository); the private repository endpoint returned 404 during this readiness check. See SECURITY.md for the current reporting limitation.
