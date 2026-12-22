# Improvements and new features

Prioritized for correctness and repeat maintainer use. These are proposals, not delivered features.

## Delivered so far

The controlled Trivy 0.77.0 producer and two-image stored regression suite are implemented. Later live runs also exercised Alpine arm64 and public Nginx amd64. See [the validation record](REAL_TRIVY.md) for exact artifacts and observed results. Stored producer settings are still unsigned claims; private registries and independent maintainer use remain unverified.

The next development increment adds a target/file/next-action hint to incomplete coverage diagnostics in terminal, Markdown, JSON, and SARIF reports. It is not part of the signed `0.2.0a2` candidate; release it only in a later signed source version.

## Next: make the release trustworthy

| Priority | Improvement | Why | Acceptance evidence |
| --- | --- | --- | --- |
| P0 | Expand real-project coverage | Public Alpine amd64/arm64 and Nginx amd64 scans do not represent a maintainer's release workflow | Independent application release-matrix trial; cache mutation and version/scan timeout failures are covered locally |
| P0 | Maintain and refresh the new real-scanner regression set | Scanner and database behavior evolves | Reviewed new snapshots and recorded compatibility differences |
| Done | Pin dependency resolution and scan it | Frozen CI/build/runtime exports and a dated advisory audit are implemented | See the December 11 audit and release verification |
| P0 | Independent maintainer trial | Internal demos do not establish usefulness | A maintainer runs a release matrix and explains each verdict without assistance |
| Done | Structured input errors for JSON checks | Consumers can identify which input failed | Versioned codes on stdout for check preflight failures |
| Done | Platform-aware multi-target manifest builder | Handwritten image matrices can omit targets | Explicit expected matrix, duplicate/missing/platform-conflict tests |
| Done | Atomic bundle publication and stable snapshots | Linux no-follow reads and no-replace publication are implemented | Mutation, symlink, interrupted-write, and concurrent-publisher regression tests |
| P1 | More scanner compatibility profiles | Trivy 0.77.0 is the only controlled producer version; public arm64 now has a stored regression fixture | Real scans and regression fixtures per additional scanner version |

## Features worth adding after the above

1. **Extend scoped matching.** The documented PURL/basic-glob subset now has 42 observed Trivy oracle cases, combined scopes, absent-PURL behavior, and duplicate-ID tests. Next add advanced glob syntax and additional package types only with oracle evidence; see [SCOPES.md](SCOPES.md).
2. **Extend lifecycle review.** Calendar expiry, scoped ownership, reason/ticket annotations, overdue reviews, and unassigned-owner flags are implemented. Next validate due-soon reminders and renewal history with maintainers; keep expiry separate from matching. See [EXCEPTIONS.md](EXCEPTIONS.md).
3. **Extend review-only patches.** Digest-bound removal suggestions and source/artifact verification are now implemented for supported block layouts. Next add paired ownership edits and wider YAML layout support with byte-preservation tests; never auto-apply. See [PATCHES.md](PATCHES.md).
4. **Baseline comparison.** Show new review candidates since the previous complete run without hiding current unknowns or changed coverage.
5. **SARIF output (delivered).** Source-linked rule review findings distinguish maintenance debt from vulnerabilities. Complete, incomplete, unsupported, and preflight-error outputs were checked against the SARIF 2.1.0 schema. See [SARIF.md](SARIF.md).
6. **Reusable GitHub workflow.** Generate complete evidence in a trusted scan job and upload safe summaries. Keep candidate policy changes visible, and test shell-injection boundaries.
7. **Evidence signing.** Integrate existing signing/verifying tools if users need authenticated provenance. Avoid implementing cryptography.
8. **Additional scanner adapters.** Add Grype or another scanner only when users request it; reuse the verdict contract while keeping scanner-specific matching and coverage rules separate.

## Features to defer

A dashboard, LLM-generated risk scoring, automatic deletion/merging, hosted raw-report uploads, broad cloud integrations, and many package managers add maintenance before the core workflow is validated. Start with a reliable CLI and one ecosystem.

## Validate usefulness

Recruit three Trivy maintainers and aim for one independent successful run plus use on a second release. Track unsafe candidate suggestions (target zero), misunderstood unknowns, setup effort, unsupported scopes, and repeat use. Report observed results rather than invented savings or adoption numbers.
