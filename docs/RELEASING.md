# Source and artifact release checks

This procedure verifies local artifacts. It does not authorize publication, tags, a visibility change, or a signing identity.

```sh
uv sync --frozen --extra dev
uv run --frozen pytest
uv run --frozen ruff check src scripts tests
uv run --frozen ruff format --check src scripts tests
uv run --frozen mypy src
uv build --no-build-isolation
(cd dist && sha256sum ignoredebt-*.whl ignoredebt-*.tar.gz > SHA256SUMS && sha256sum --check SHA256SUMS)
uv venv /tmp/ignoredebt-release-check
uv pip install --python /tmp/ignoredebt-release-check/bin/python --require-hashes -r requirements/runtime.txt
uv pip install --python /tmp/ignoredebt-release-check/bin/python --no-deps dist/ignoredebt-*.whl
(cd /tmp && /tmp/ignoredebt-release-check/bin/ignoredebt --help)
uvx --from pip-audit==2.10.1 pip-audit --disable-pip --no-deps -r requirements/development.txt
```

Use an unused virtual-environment path. Build isolation is disabled intentionally: the frozen development environment contains the exact Hatchling build backend and its locked dependencies. Published wheel metadata retains compatible version ranges, so ordinary `pip install .` does not reproduce the reviewed lock. CI, the composite action, and the Docker build install hash-pinned exports before installing the project without dependency resolution.

CI retains the wheel, source archive, and SHA256SUMS as downloadable artifacts after tests pass. Checksums bind downloaded bytes only when the checksum itself is trusted; they do not authenticate a maintainer. The manual candidate workflow below uses this repository's GitHub Actions identity. Before publication, complete a real signed run and independently verify its provenance. Do not substitute an ephemeral local key for release authentication.

The PyPI project-name endpoint is checked in the dated verification record. A 404 indicates no visible project at check time; it does not reserve a name or guarantee permission to publish. Recheck immediately before a separately authorized release.

For experimental `0.2.0a1`, confirm that GitHub private-report notifications are monitored and verify a signed artifact for the exact release source commit. The independent real-matrix maintainer trial remains required before a stable release; the alpha must clearly state that this validation is pending. Authenticated producer evidence may be required by a deployment and is not provided by distribution signing. The alpha candidate from commit `215795f` passed independent verification on December 16, 2026; later source changes or rebuilt bytes require a new candidate. GitHub private vulnerability reporting is enabled on the public repository. These checks do not publish a PyPI package, container registry release, or Marketplace listing. An older `v0.1.0` Git tag exists, but no GitHub release was published by this procedure.

## Manual signed candidate workflow — no publication

```mermaid
flowchart TD
    A[Review main SHA] --> B[Manual dispatch with expected SHA]
    B --> C{Build and validation pass?}
    C -- No --> X[Stop; no signed candidate]
    C -- Yes --> D{Mode}
    D -- validate-only --> U[Upload unsigned rehearsal artifact]
    D -- signed --> S[Fresh signing runner checks artifact ID and manifest digest]
    S --> T[Attest wheel, source archive, manifest, checksums]
    T --> V{Identity, source SHA, policy, and tamper checks pass?}
    V -- No --> X
    V -- Yes --> W[Upload verified signed candidate]
    W --> I[Independent download and verification]
    I --> R{All release gates and separate publication approval complete?}
    R -- No --> H[Hold publication]
    R -- Yes --> P[Separate publication process]
```

The [release-candidate workflow](../.github/workflows/release-candidate.yml) uses the repository's GitHub Actions OIDC identity and Sigstore-backed GitHub attestations. It does not create Git tags, GitHub releases, PyPI/GHCR uploads, or Marketplace listings. It uploads short-lived workflow artifacts only. Attestation creation itself registers signed provenance with GitHub; it is not a package release. For public repositories the signing infrastructure also records transparency information publicly.

The workflow runs only by manual dispatch on `main`. Supply the full SHA that `main` will resolve to when the run starts; a mismatch aborts rather than signing a different commit. For example, resolve and review the current main SHA, then replace `REVIEWED_MAIN_SHA`:

```sh
gh workflow run release-candidate.yml \
  --repo KADHIRAVANEG/ignoredebt --ref main \
  -f expected_sha=REVIEWED_MAIN_SHA -f mode=validate-only
```

`validate-only` runs frozen installation, tests, lint, strict types, dependency auditing, export checks, a fresh build, candidate validation, and clean wheel installation. Its `unsigned-candidate-RUN_ID-ATTEMPT` artifact is explicitly UNSIGNED and cannot close the signing gate. Signing is never attempted in this mode. Download it for inspection; do not distribute it as a verified signed release.

Once GitHub attestation availability is established, use:

```sh
gh workflow run release-candidate.yml \
  --repo KADHIRAVANEG/ignoredebt --ref main \
  -f expected_sha=REVIEWED_MAIN_SHA -f mode=signed
```

The `signed` mode is the default. Signing runs on a separate fresh hosted runner after the build succeeds. That job installs no candidate package or third-party Python dependencies. It downloads only the immutable artifact ID emitted by the current run's build job. The manifest digest is also passed directly through the build job output and checked before signing, so a substituted bundle cannot authenticate itself by recomputing its own manifest/checksums. Canonical manifest and checksum validation reject extra/missing files, different source/run identities, altered bytes, unsupported names, special files, and symlinks. An unsigned manifest and checksums alone do not authenticate an artifact.

The build job has only `contents: read`. Only the signing job receives `id-token: write` and `attestations: write`, plus read permissions. Both check out the workflow's exact source SHA without persisted Git credentials. Actions are pinned to full commit SHAs. Dispatch values enter the shell via environment variables and are validated as data. There is no arbitrary checkout ref, external artifact run ID, package publishing credential, or `contents: write` permission.

GitHub signs all four subjects: wheel, source archive, `candidate.json`, and `SHA256SUMS`. Verification requires the exact repository, workflow certificate identity, source ref, source SHA, signer SHA, OIDC issuer, SLSA provenance predicate, and hosted runner policy. GitHub CLI treats `--cert-identity` and `--signer-workflow` as mutually exclusive; the exact certificate identity includes the workflow path and `main` ref. The verifier also tests a modified artifact copy and fails if it is accepted. Only after all these checks does the workflow upload `verified-signed-candidate-RUN_ID-ATTEMPT`, containing those four files, `provenance.sigstore.json`, and `verification.json`. Artifacts expire after 14 days; retain approved candidate files separately if needed for a later authorized release.

GitHub CLI must support `--source-digest`, `--source-ref`, and `--signer-digest`. Older versions are refused; constraints are never silently removed. A signing-service, permission, verification, or tamper-control failure stops the signed job. The separately retained unsigned build artifact remains unsigned after such a failure.

### Verify downloaded candidates independently

Use a recent GitHub CLI with the required flags. Obtain the expected full SHA from a separately reviewed maintainer reference; do not trust only the candidate's self-reported SHA. Set `candidate_sha` accordingly, change into the downloaded signed-candidate directory, and verify each subject with the bundled attestation:

```sh
candidate_sha=REVIEWED_MAIN_SHA
for candidate_file in ignoredebt-*.whl ignoredebt-*.tar.gz candidate.json SHA256SUMS; do
  gh attestation verify "$candidate_file" \
    --repo KADHIRAVANEG/ignoredebt \
    --cert-identity https://github.com/KADHIRAVANEG/ignoredebt/.github/workflows/release-candidate.yml@refs/heads/main \
    --source-ref refs/heads/main \
    --source-digest "$candidate_sha" --signer-digest "$candidate_sha" \
    --cert-oidc-issuer https://token.actions.githubusercontent.com \
    --predicate-type https://slsa.dev/provenance/v1 \
    --deny-self-hosted-runners --bundle provenance.sigstore.json || exit 1
done
sha256sum --check SHA256SUMS
```

The bundle carries signatures; `verification.json` is a workflow record, not a substitute for independent cryptographic verification. Bundled verification checks identities recorded at signing time and does not establish present ownership after a repository rename. For current-repository attestation lookup, omit `--bundle` and use GitHub's API. A checksum check alone is insufficient if an attacker replaced both files and checksums. Do not install artifacts until provenance and checksums pass.

### Availability and remaining gates

[GitHub artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) are available for public repositories on current plans; private/internal repositories require Enterprise Cloud. IgnoreDebt became public on December 16, 2026, and GitHub private vulnerability reporting was enabled. The [signed run 49737182333](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49737182333) succeeded for commit `ead5675`, and its downloaded artifacts passed independent verification. A successful validate-only run and mocked verifier tests alone do not demonstrate real signing.

The signing gate closes only after an actual `signed` run succeeds and an independent download verifies against the reviewed commit, including rejection of a modified artifact. Record that run and verification evidence in VERIFICATION.md. Confirm monitored private reporting before experimental publication; complete [the independent maintainer trial](MAINTAINER_TRIAL.md) before a stable release. Signing release distributions does not authenticate imported Trivy scan evidence.

Reference: [GitHub CLI verification policy flags](https://cli.github.com/manual/gh_attestation_verify). PyPI Trusted Publishing remains separate, unconfigured publication work.

Observed on December 11, 2026: signed-mode [run 48765009108](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/48765009108) reached the attestation action, but GitHub rejected persistence because this was a user-owned private repository. That historical run produced no verified signed candidate. The later public-repository run and independent verification are recorded in [VERIFICATION.md](VERIFICATION.md).
