# Verification log

## AUR alpha package preflight — December 19, 2026

The prepared `PKGBUILD` downloaded the public PyPI `ignoredebt-0.2.0a1.tar.gz` and `makepkg --verifysource` passed SHA-256 `02b5366ea426e1aa25819b684a1f97fc7d5b126e7a1351c25e532eaaa9ada215`. With current Arch build and runtime dependencies installed, `makepkg --cleanbuild` built the wheel, ran all 314 tests on Python 3.14, and produced `ignoredebt-0.2.0a1-1-any.pkg.tar.zst`. `makepkg --printsrcinfo` matched the committed `.SRCINFO`. `namcap` reported only false-positive unresolved imports of modules within `ignoredebt` and no other findings. The package contained `usr/bin/ignoredebt` and the Python module under `/usr/lib/python3.14/site-packages`; the extracted package CLI ran `--help` with system Python. This was a local build with the installed Arch dependencies, not a clean chroot build.

The public [AUR package page](https://aur.archlinux.org/packages/ignoredebt) listed `ignoredebt 0.2.0a1-1` on December 19. The public AUR `PKGBUILD` and `.SRCINFO` had the same SHA-256 hashes as the reviewed files in this repository. This verifies that the recipe is visible and unchanged at inspection time; it does not establish every user's build environment.

## PyPI and npm alpha publication — December 19, 2026

PyPI accepted `ignoredebt==0.2.0a1`. The public [PyPI release](https://pypi.org/project/ignoredebt/0.2.0a1/) lists wheel SHA-256 `c65ce8542ac5e8cc86317c10e46312c8cae76bc0ff733257df26fcf95c340d57` and source archive SHA-256 `02b5366ea426e1aa25819b684a1f97fc7d5b126e7a1351c25e532eaaa9ada215`, matching the independently verified signed candidate. A clean Python 3.12 environment installed that version from PyPI and ran `ignoredebt --help`. The published source archive was fetched again and its checksum matched the AUR `PKGBUILD`; `makepkg --verifysource` passed against the PyPI URL.

The `joker53` npm account submitted `ignoredebt@0.2.0-alpha.1` with the `next` tag. npm initially exposed only a `0.0.0-stage` placeholder while processing. The actual [npm version](https://www.npmjs.com/package/ignoredebt/v/0.2.0-alpha.1) then became public. Both `next` and `latest` currently resolve to the alpha. The public tarball SHA-1 `295112c4e4053a0df0554ad9297d4a982172426a` matches the prepared tarball; the fetched archive contains only `LICENSE`, `README.md`, `bin/ignoredebt.js`, and `package.json`. A clean npm install launched the separately installed PyPI CLI successfully.

## Fresh signed alpha candidate — December 18, 2026

After the private-report gate was recorded, [develop CI 50237097765](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/50237097765) and [main CI 50237247653](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/50237247653) passed on Python 3.11 and 3.12. [Signed candidate run 50237374024](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/50237374024) passed build and signing for exact `main` source commit `b9a82d2bca26abbefbd94948c35fd7d64a380617`, including the current README artwork and private-report record. The artifact is `verified-signed-candidate-50237374024-1`.

An independent download passed `sha256sum --check SHA256SUMS`. Checksum-verified GitHub CLI 2.107.0 verified the wheel, source archive, `candidate.json`, and `SHA256SUMS` against the exact repository, workflow identity, main ref, source/signer SHA, OIDC issuer, SLSA predicate, and hosted-runner requirement. Appending one byte to a copied wheel caused verification to fail. Twine 7.0.0 accepted both distributions. The wheel installed in a clean Python 3.12 environment, and the npm launcher invoked that installed wheel successfully. Wheel SHA-256: `c65ce8542ac5e8cc86317c10e46312c8cae76bc0ff733257df26fcf95c340d57`. Source archive SHA-256: `02b5366ea426e1aa25819b684a1f97fc7d5b126e7a1351c25e532eaaa9ada215`. The AUR recipe now pins this source hash, and a local `makepkg --verifysource` passed against the signed archive; fetching it from PyPI and submitting to AUR still await PyPI publication.

No registry upload, tag, or GitHub release occurred. The verified bytes are stored locally under `/tmp/ignoredebt-alpha-50237374024` for this session and in the GitHub Actions artifact until expiry. The signed source commit remains `b9a82d2`; this later documentation update does not change those signed bytes.

## Private reporting and release artifact recheck — December 18, 2026

The maintainer enabled **Watch → Custom → Security alerts** for the public repository; watched-repository notifications were already configured for GitHub and email. A separate `JOKER-53` account submitted [GHSA-gv6p-6rwh-5996](https://github.com/KADHIRAVANEG/ignoredebt/security/advisories/GHSA-gv6p-6rwh-5996) with `TEST ONLY` in the summary and an explicit statement that no vulnerability was alleged. The maintainer's Gmail inbox received the GitHub notification at 06:01 UTC on December 18. The `KADHIRAVANEG` account replied in the private advisory, then closed it without accepting or publishing it. This verifies delivery to that mailbox and the private response path at test time; it does not guarantee future email delivery.

The still-available [signed candidate run 49743619360](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49743619360) was downloaded again. `sha256sum --check` passed for the manifest, wheel, and source archive. A checksum-verified GitHub CLI 2.107.0 independently verified all four signed subjects against the repository, workflow identity, `main` ref, exact source/signer SHA `215795ff224b520c746c8bc0d65436f3eb0316f9`, OIDC issuer, SLSA predicate, and hosted-runner requirement. Twine 7.0.0 accepted the wheel and source archive; local Twine 6.2.0 rejected their Metadata-Version 2.5. A clean Python 3.12 environment installed the signed wheel with hash-pinned runtime dependencies and ran `ignoredebt --help`. `npm pack --dry-run --json` listed only `LICENSE`, `README.md`, `bin/ignoredebt.js`, and `package.json` for `0.2.0-alpha.1`.

The PyPI `ignoredebt` endpoint returned 404, npm returned 404 for the package name, and AUR search returned zero names on December 18. Names remain unreserved. No registry package, AUR recipe, Git tag, or GitHub release was published by this recheck. PyPI publishing credentials are absent from this shell and `npm whoami` returns 401; these account authentication steps block the respective uploads.

## Independently verified experimental alpha candidate — December 16, 2026

Hosted [develop CI run 49743352418](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49743352418) and [main CI run 49743477965](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49743477965) passed after the alpha-version verifier fix, including 314 tests on Python 3.11/3.12. The [signed candidate run 49743619360](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49743619360) then passed build and signing for exact source commit `215795ff224b520c746c8bc0d65436f3eb0316f9` and uploaded `verified-signed-candidate-49743619360-1`.

The downloaded `0.2.0a1` wheel, source archive, `candidate.json`, and `SHA256SUMS` all passed independent GitHub CLI 2.107.0 verification against the exact repository, workflow certificate identity, main ref, source/signer SHA, OIDC issuer, SLSA provenance predicate, and hosted-runner policy. `sha256sum --check SHA256SUMS` passed; a one-byte wheel mutation failed verification (exit 1). Wheel SHA-256: `0525c7910ddb1f5d84b489f801266e6c2a47e9bf67476e64d93dfda7e2eaa18b`. Source archive SHA-256: `bb1da7518468add6e661fbc3d230b64e327a46bd64f80206930bcaeb0880afe1`.

The prepared AUR recipe used that exact signed source archive in a local `file://` rehearsal. `makepkg --verifysource` passed, and `makepkg --nodeps --cleanbuild` built the package and ran 314 tests on Python 3.14. The archive contained `usr/bin/ignoredebt` and the installed module under `/usr/lib/python3.14/site-packages/`, with no temporary-environment path. This rehearsal skipped pacman dependency checks and did not fetch from PyPI; remote source retrieval, `namcap`, and AUR submission remain open. No registry upload, tag, or GitHub release occurred.

## Experimental alpha package preparation — December 16, 2026

Version `0.2.0a1` was prepared for the Python wheel/source archive and AUR template; npm uses the SemVer equivalent `0.2.0-alpha.1`. The frozen 310-test suite, Ruff lint/format, strict mypy, wheel/source builds, and `twine check` passed locally. A clean Python 3.12 environment installed the wheel, and a packed npm tarball launched that installed CLI successfully. The npm tarball contained only its license, README, launcher, and package metadata.

[Initial signed alpha candidate run 49743075053](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49743075053) built both distributions but failed closed during candidate preparation: the release helper accepted final and `rc` versions but rejected PEP 440 alpha syntax. No signing job ran and no verified signed artifact was uploaded. The helper now accepts bounded `a`, `b`, and `rc` suffixes; its 52 focused tests and a local preparation/validation roundtrip using the actual alpha wheel and source archive passed. A fresh hosted signed run is still required.

The AUR template was rendered against a **local, unpublished** source archive for a rehearsal. `makepkg --verifysource` passed its SHA-256 check, and `makepkg --nodeps --cleanbuild` built the wheel, ran all 310 tests on Python 3.14, and produced an Arch package. The first rehearsal exposed installation under the temporary virtual environment; adding `--prefix=/usr` corrected the package layout. The final archive contained `usr/bin/ignoredebt` and `usr/lib/python3.14/site-packages/ignoredebt/__main__.py`, with no temporary-environment path. Dependency checks were skipped for this isolated rehearsal; a clean package environment, `namcap`, the final published source URL/checksum, and AUR submission remain unverified.

No PyPI, npm, or AUR upload was performed. The independent real-project trial remains open for stable release. GitHub private-report notification monitoring is unverified and blocks experimental publication under the current plan. The local npm CLI returned HTTP 401 for `npm whoami` despite the user's browser account, so publishing authentication is not configured in this shell.

## Internal trial checklist rehearsal — December 16, 2026

The signed wheel from source commit `4ba8a467e89ff88600cb2422906f19179f298601` was installed in a clean environment and exercised against freshly captured public-image evidence and disposable failure cases. The complete results, commands, digests, and limitations are in the [internal rehearsal report](trials/2026-12-16-internal-rehearsal.md). The result is **PARTIAL** because the author operated it and no independent real-project release matrix or participant confirmation exists. The independent maintainer gate remains open.

## Registry preparation and npm launcher — December 16, 2026

- Hosted [develop CI run 49739688035](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49739688035) and [main CI run 49739834893](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49739834893) passed on Python 3.11 and 3.12 for the npm launcher increment. Both included frozen tests, lint, formatting, strict types, dependency auditing, wheel installation, workflow lint, and npm packaging/launch checks.
- Frozen local suite: **310 pytest tests passed**; Ruff lint and format checks passed; strict mypy passed for 22 source files and `scripts/release_candidate.py`. The wheel and source archive built, and `twine check` passed for both. `pip-audit 2.10.1` reported no known vulnerabilities in the pinned development export when given a dedicated cache directory.
- Arch compatibility: separate Python 3.14.10 and Python 3.12.15 environments with `ruamel.yaml` 0.19.1, Typer 0.29.3, and packageurl-python 0.17.6 each passed the 310-test suite. The frozen project lock still selects `ruamel.yaml` 0.18.17. These local runs establish compatibility for those exact combinations, not all future Arch updates.
- Clean wheel installation outside the checkout succeeded. `python -m ignoredebt --help` and the npm launcher invoking that installed wheel both succeeded. An npm tarball contained only `LICENSE`, `README.md`, `bin/ignoredebt.js`, and `package.json`; its installed launcher returned 0 for the matched fixture, 1 for unmatched, and 2 for incomplete and unsupported, with JSON verdicts as expected. A missing configured Python executable returned 2 with a diagnostic.
- PyPI and npm name endpoints returned 404, and AUR RPC returned zero matches at check time. No name is reserved. The old `v0.1.0` tag points to an earlier commit. No registry package, AUR recipe, or release tag was published by these checks. The independent maintainer trial and monitored private-report response path have not been evidenced; they remain release gates.

For exact source commit `4ba8a467e89ff88600cb2422906f19179f298601`, [live Trivy run 49740018009](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49740018009) passed the pinned scanner download/checksum, scope oracle, public Alpine amd64/arm64 and Nginx amd64 scans, and matrix review. This is a public-image integration run, not an independent real-project trial.

The [signed candidate run 49740017746](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49740017746) passed its build and signing jobs for that same commit and uploaded `verified-signed-candidate-49740017746-1`. A separate download passed `sha256sum --check SHA256SUMS` and GitHub CLI 2.107.0 Sigstore bundle verification for the wheel, source archive, manifest, and checksum file with the exact workflow identity, source/signer SHA, main ref, OIDC issuer, SLSA predicate, and hosted-runner policy. Appending a byte to a copied wheel caused verification to exit 1. This candidate has package version `0.1.0` and is bound to that source commit only; it is not a published registry release and does not replace the old tag.

## Independently verified signed candidate — December 16, 2026

The [signed candidate run 49737182333](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49737182333) succeeded for reviewed `main` commit `ead5675985f2a5cb38231c433a4661733c9aa152` and uploaded `verified-signed-candidate-49737182333-1`. Its downloaded six-file artifact contained the wheel, source archive, `candidate.json`, `SHA256SUMS`, `provenance.sigstore.json`, and `verification.json`. The manifest bound repository, workflow, ref, commit, run ID, attempt, package version, and distribution hashes.

Independent verification used checksum-verified GitHub CLI 2.107.0 and the command in [RELEASING.md](RELEASING.md#verify-downloaded-candidates-independently), with the reviewed commit pinned as both source and signer digest. All four subjects passed Sigstore bundle verification with the repository, workflow certificate identity, `main` ref, OIDC issuer, SLSA predicate, and hosted-runner constraints. `sha256sum --check SHA256SUMS` passed for the manifest, wheel, and source archive. Appending one byte to a copied wheel caused independent attestation verification to exit 1. The workflow's own verification and this separate download agree. This closes the signing check for that exact source commit only; no package was published.

## Repository visibility and private reporting — December 16, 2026

The maintainer attempted to make `KADHIRAVANEG/ignoredebt` public with `gh repo edit`, but local GitHub CLI 2.60.1 did not recognize the visibility acknowledgment flag. The repository API update with `private=false` succeeded. Two subsequent repository reads reported public visibility, and `GET /repos/KADHIRAVANEG/ignoredebt/private-vulnerability-reporting` returned `{"enabled":true}` after the reporting endpoint was enabled. A scan of all 46 reachable commit trees found no common credential patterns or suspicious secret filenames; this limited check cannot prove the absence of every sensitive value. Full Git history, commit author email addresses, and GitHub Actions history are public. Security advisory notification monitoring has not been verified. No package publication was performed by this change.

## Public arm64 producer validation — December 14, 2026

The manual [live workflow run 49332670750](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49332670750) passed its pinned Trivy 0.77.0 oracle, two-image amd64 capture/review, and an additional controlled `linux/arm64` scan/review of the newer immutable Alpine image. The downloaded arm64 report and evidence bound the requested digest and platform; the exact hashes and limits are recorded in [REAL_TRIVY.md](REAL_TRIVY.md). A separate [main run 49332412604](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49332412604) refreshed the amd64 public-image check before this workflow change. Neither run is an independent application-image maintainer trial.

The downloaded arm64 report and evidence were later committed unchanged under `tests/fixtures/real-trivy-arm64/`. A separate three-case offline regression checks the actual finding, report digest failure, and platform mismatch. Its fixed review clock comes from the recorded capture and is not an operational freshness bypass.

The subsequent [live workflow run 49334015892](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49334015892) also scanned a pinned public Nginx application-server image and reviewed its `linux/amd64` evidence successfully. Its downloaded report hash, database digest, image identity, and finding count are recorded in [REAL_TRIVY.md](REAL_TRIVY.md). This public-image run does not close the independent maintainer gate.


## Signed-candidate workflow and trial preparation — December 11, 2026

- Added an independent maintainer trial checklist and an explicitly NOT STARTED report template. No participant or trial outcome is invented; the adoption gate stays open.
- Added a manual main-only candidate workflow with an exact expected source SHA. Build and signing use separate runners and permissions; only signing receives OIDC/attestation write permission. No publication or tag step exists.
- Candidate validation binds exact distribution files, canonical manifest/checksums, repository, source SHA, workflow ref, run ID, and attempt. Same-run immutable artifact-ID selection and a manifest digest carried independently through job outputs protect the transfer to signing.
- Signed mode attests all four subjects and delegates cryptographic checking to GitHub CLI with exact workflow/certificate, source/signer SHA, source ref, issuer, predicate, and hosted-runner constraints. A modified-copy negative control must fail. Older CLI versions lacking commit/ref constraints are rejected.
- 300 tests pass locally, including 47 release-policy tests covering input injection, context substitution, missing/extra/special files, tampering, recomputed manifests/checksums, transfer substitution, verifier errors/timeouts, and unsigned-mode restrictions. Verifier unit tests mock gh; they do not establish real cryptographic signing.
- Ruff lint/format, strict mypy for source and the new standard-library helper, actionlint 1.7.12 workflow schema/expression checks, and Git whitespace checks pass. actionlint is checksum-pinned in CI and candidate builds; its optional shellcheck integration is disabled.
- Actual GitHub signing remains subject to private-repository plan availability. No account/visibility change, tag, release, or package publication is part of this increment. Hosted evidence for implementation commit `43df167a74c21288c7695922cc5217cfbd6537ce`:
  - [Main CI 48764936414](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/48764936414) and [develop CI 48764931850](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/48764931850) passed on Python 3.11/3.12, including actionlint, 300 tests, strict types, audit, and clean installation.
  - [Validate-only run 48764935850](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/48764935850) passed and uploaded the four-file unsigned candidate. The downloaded artifact also passed local structure/hash/run-context validation. No cryptographic signature is claimed for that artifact.
  - [Signed-mode run 48765009108](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/48765009108) passed build, dispatch identity, artifact-ID download, and independent manifest-digest transfer checks, then FAILED at GitHub attestation persistence with: "Feature not available for user-owned private repositories. To enable this feature, please make this repository public." Verification and verified-signed artifact upload did not run. This is a service-availability blocker, not a successful signing test. The signing gate remains open; visibility stays private.
  - No GitHub release exists after the task. No tag or registry publication step was executed.


## Production-readiness increment — December 11, 2026

- 253 tests pass locally on Python 3.12.15. New tests cover cached input bytes, mid-read changes, same-byte rewrites and replacements, special files, symlinked parents, aggregate limits, context cleanup, and rejection of a success report after concurrent source modification.
- Publication tests cover write/fsync failures, second-file failure, unsupported rename, pre-existing files/directories/dangling symlinks, staging-name collision, destination races, and concurrent publishers. A post-publication parent-fsync failure intentionally retains a complete destination and reports failure.
- Scanner tests reject database mutation and report mutation between validation and publication. Existing captured real-Trivy replay and all patch/lifecycle/scope tests pass.
- Ruff lint/format and strict mypy (21 source files) pass. Workflow/action YAML parses; local documentation links and Git whitespace checks pass.
- Frozen lock/export installation, wheel and source builds, checksums, archive contents, and clean wheel invocation outside the checkout pass. The clean wheel returns expected exits 0/1/2/2 for matched/unmatched/incomplete/unsupported examples.
- The two-stage Docker build passes with a digest-pinned Python base, hash-pinned dependencies, and UID/GID 65532. The matching fixture passes in a read-only container with no network, dropped capabilities, and no-new-privileges.
- The initial audit found development-only pytest 8.4.2 affected by CVE-2025-71176; the lock now resolves pytest 9.2.0. The final collector checks 7 direct and 21 registry-verified transitive packages with no known advisories. pip-audit 2.10.1 over the full exported environment also reports no known vulnerabilities. Coverage limits and raw results are preserved in [the audit record](audits/2026-12-11/README.md).
- The PyPI name endpoint returned HTTP 404; no name was reserved. GitHub private vulnerability reporting returned HTTP 404 for the private repository. SECURITY.md documents the current collaborator route and requires a monitored private contact before public release.
- This increment builds checksummed artifacts but does not sign/publish them, reserve a signing identity, change visibility, or claim an independent maintainer trial. Linux filesystem support is explicit. See [TRUST.md](TRUST.md) and [RELEASING.md](RELEASING.md).

Hosted verification for implementation commit `79be6d0817344322bbf617d56c032b5f43c9f7f1`:

- [Main CI run 48758655711](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/48758655711) and [develop CI run 48758651569](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/48758651569) passed on Python 3.11 and 3.12, including frozen export checks, dependency audits, checksums, clean installation, and uploaded release candidates.
- [Live Trivy run 48758656482](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/48758656482) passed: checksum-verified Trivy 0.77.0, all 42 oracle comparisons, fresh database preparation, both pinned public Alpine image scans, complete matrix review, and uploaded full evidence. Older/current images reported 22/14 unique advisory IDs. The downloaded bundles also passed clean-wheel reviews outside the checkout: full matrix exit 0, current-only matrix exit 1 for CVE-2022-48174. Image/database/report identities are retained in [live-verification.json](audits/2026-12-11/live-verification.json). Hosted raw artifacts expire after seven days; existing committed real fixtures remain available for offline regression tests.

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

The earlier live runs in this record exercised Linux amd64 public Alpine images only. The December 14 runs additionally exercised public Alpine arm64 and Nginx amd64 images. Private registries, production application release matrices, independent maintainer adoption and non-Linux filesystem compatibility remain unverified. Snapshot and dependency checks are recorded in the later production-readiness increment. Producer metadata is unsigned. A passing review is about scanner-observed matches within declared coverage, not universal remediation or authenticated provenance.

Hosted [CI run 48247084128](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/48247084128) passed on Python 3.11 and 3.12 for source merge `ce0c7c7`, including tests, lint, formatting, strict types, wheel build, and clean installation. The manual live-scanner workflow is provided for repeat capture, not silently dispatched as a release. No PyPI, GHCR, Marketplace, AUR package, or version tag was published by this increment.
