# IgnoreDebt TODO and release plan

Work one milestone at a time. Checked items describe implemented work; runtime verification is recorded separately in [docs/VERIFICATION.md](docs/VERIFICATION.md). The experimental PyPI, npm, and AUR alpha packages do not imply production certification.

## Completed foundation

- [x] Python package, Typer CLI, typed decision models, and source installation.
- [x] Four synthetic fixture outcomes: matched, unmatched, incomplete, unsupported.
- [x] Bounded data-only readers, duplicate-key rejection, YAML alias/depth rejection.
- [x] Evidence digest, freshness, successful status, and explicit unfiltered assertions.
- [x] Refuse unknown rules instead of approximating PURL/path/expiry semantics.
- [x] Actual YAML source lines and escaped terminal/Markdown reports.
- [x] Unit, integration, and golden-output tests.
- [x] CI type/lint/format checks, wheel build, and clean-install smoke test.
- [x] Apache-2.0 license and working source README.

## Completed milestone: real scanner producer

- [x] Add `ignoredebt scan` for an immutable public container image.
- [x] Pin a supported real producer version: Trivy 0.77.0.
- [x] Isolate inherited scanner environment, user config, and registry credentials.
- [x] Use explicit vulnerability scanner, all severities, empty exclusions, and frozen database.
- [x] Bind report bytes, actual repository digest, platform, and database content digest.
- [x] Refuse failed scans, identity mismatches, existing output, and mutable image tags.
- [x] Add a reproducible public-image capture script and producer contract tests.
- [x] Execute two real public-image scans and preserve full reports/provenance.
- [x] Test matched, unmatched, missing, tampered, wrong-platform/settings/identity, and stale outcomes.
- [x] Fault-inject database mutation and scanner version/scan timeouts; refuse bundle publication.
- [x] Add an opt-in manual workflow to repeat live public-image validation.
- [x] Exercise pinned public Alpine amd64/arm64 and Nginx amd64 images in the live workflow; record exact evidence in [REAL_TRIVY.md](docs/REAL_TRIVY.md).
- [x] Preserve the public arm64 raw report/evidence as a committed offline regression with matched, tampered, and wrong-platform outcomes.

## Current milestone: independent maintainer validation

Recruit a Trivy project maintainer who did not implement IgnoreDebt. Have them enumerate a real release matrix independently, run the candidate without undocumented assistance, inspect the verdicts, and complete [the trial report](docs/trials/TEMPLATE.md). Public-image workflow runs do not close this gate.

## P0: release gates

- [x] Prepare the [independent maintainer checklist](docs/MAINTAINER_TRIAL.md) and an uncompleted report template.
- [x] Run an [internal checklist rehearsal](docs/trials/2026-12-16-internal-rehearsal.md) on fresh public-image evidence; result PARTIAL and independent trial still required.
- [ ] Complete one independent maintainer trial on a real release matrix and record participant confirmation before a stable release; experimental alpha remains explicitly unvalidated on a real project.
- [x] Pin and review dependency resolution for repeatable development/CI.
- [x] Audit dependencies and document advisories before a public release.
- [x] Review the trust contract: producer settings remain unsigned claims in stored bundles.
- [x] Add atomic bundle publication and race-resistant input snapshotting.
- [x] Exercise actual Python 3.11 and 3.12 CI and clean wheel installation (GitHub CI run 48247084128).
- [x] Add SECURITY.md/CONTRIBUTING.md and document the reporting route.
- [x] Make the repository public and enable GitHub private vulnerability reporting (verified December 16, 2026).
- [x] Confirm security advisory notifications are monitored and test the response path before package publication (December 18; see [verification log](docs/VERIFICATION.md)).
- [x] Check PyPI name endpoint (404 on December 11, 2026) and build/checksum release candidates.
- [x] Implement a manual signed-candidate workflow using the repository GitHub Actions identity, strict verification, and a separate unsigned rehearsal mode.
- [x] Complete a real signed run and independent artifact/tamper verification for the `0.2.0a1` source commit `b9a82d2` ([evidence](docs/VERIFICATION.md)); repeat for any later release source commit.
- [ ] Independently verify a signed `0.2.0a2` candidate from the exact promoted source commit before publication.

## P1: useful next improvements

- [x] Versioned JSON errors for input failures in `check --format json`.
- [x] Explicit expected-platform matrix builder and missing-target diagnostics.
- [x] PURL/path matching for the documented subset, checked against Trivy 0.77.0.
- [ ] Extend brace/class/escaped globs and additional PURL package types with oracle tests.
- [x] Calendar-date expiry and optional scoped ownership sidecar, separate from matching verdicts.
- [x] Expired/unassigned/overdue review flags, schema-2 reports, UTC boundary and CLI tests.
- [ ] Optional due-soon reminders and reviewed renewal history, after maintainer feedback.
- [ ] Windows/macOS invocation and filesystem compatibility tests.
- [x] A second tested platform with stored real scanner fixtures: public Alpine `linux/arm64` with Trivy 0.77.0.
- [ ] A second controlled scanner-version profile with real fixtures and compatibility checks.

## P2: optional features after repeat use

- [x] Review-only removal patches bound to source/patch/candidate digests; no auto-apply.
- [x] Byte-preserving block edits, stale-input verification, Git applicability tests, and ownership-orphan refusal.
- [ ] Paired ignore/ownership edits and broader YAML layouts after preservation tests.
- [ ] Compare complete review baselines with changed-coverage warnings.
- [x] SARIF output with source-linked findings and schema validation.
- [ ] Authenticated evidence using existing signing tools.
- [ ] Reusable trusted scan workflow, private-registry support with explicit credential design.
- [ ] Another scanner adapter only after users request it.

## Publishing and branching

Use one feature branch per change from `develop`. Integrate verified increments into `develop` for testing, promote them to showcase branch `main` after CI passes, and delete the merged feature branch. Do not rewrite history. A source merge is not a release approval. The experimental PyPI, npm, and AUR packages are published; GHCR/Marketplace publication and version tags remain separate release work.

Do not build a dashboard or automatic remediation platform before repeat CLI use. See [prioritized suggestions](docs/IMPROVEMENTS.md) for rationale and acceptance evidence.
