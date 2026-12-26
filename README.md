# IgnoreDebt

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/ignoredebt-logo-dark.svg">
  <img src="assets/ignoredebt-logo.svg" alt="IgnoreDebt" width="394">
</picture>

Review Trivy vulnerability exceptions against the scan coverage you actually have.

**Status: experimental alpha CLI.** [`ignoredebt==0.2.0a1`](https://pypi.org/project/ignoredebt/0.2.0a1/) is published on PyPI. Source, real Trivy fixtures, and Linux filesystem hardening are tested. The project has no container release or independently validated production workflow. Do not use a green result as proof that an image is safe.

The source tree is preparing `0.2.0a2`, including SARIF output. Until that candidate is signed and published, install the published `0.2.0a1` package for registry use; its CLI does not include SARIF.

The same alpha is available as the [AUR `ignoredebt` recipe](https://aur.archlinux.org/packages/ignoredebt). The [npm `ignoredebt` launcher](https://www.npmjs.com/package/ignoredebt/v/0.2.0-alpha.1) requires a separate Python installation; npm alone does not install the CLI.

## Demo video

Click the preview to watch a captioned walkthrough of actual CLI output from three synthetic fixtures: matched, unmatched, and incomplete coverage. The fixed `--now` clock makes this a reproducible demonstration, not a live scan.

<p align="center">
  <a href="docs/media/ignoredebt-demo.mp4">
    <img src="docs/media/ignoredebt-demo.gif" alt="Vulnerability exception review video preview" width="920">
  </a>
</p>

## Why it exists

An ignore rule may stop matching the web image while still matching a worker. IgnoreDebt checks a declared matrix of exported scans before identifying an unmatched rule for human review. Missing evidence blocks a complete result.

## Install the experimental alpha

Use Linux with Python 3.11 or 3.12. Keep the alpha in a dedicated environment:

```sh
python3.12 -m venv ~/.local/share/ignoredebt-venv
~/.local/share/ignoredebt-venv/bin/python -m pip install 'ignoredebt==0.2.0a1'
~/.local/share/ignoredebt-venv/bin/ignoredebt --help
```

## Install from this checkout

Requires Linux and Python 3.11 or 3.12 for the hardened filesystem profile. No Docker, cloud account, or Trivy executable is needed to run the included synthetic examples.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/ignoredebt --help
```

Alternatively, with uv installed:

```sh
uv sync --frozen --extra dev
uv run ignoredebt --help
```

## Run the four examples

These committed scans are synthetic and timestamped December 5, 2026. `--now` is an explicit **demo/test clock override**, not a freshness bypass for operational reviews. Omit it for actual reviews so the real current time is used.

```sh
uv run ignoredebt check \
  --ignore tests/fixtures/still-matched/.trivyignore.yaml \
  --manifest tests/fixtures/still-matched/targets.yaml \
  --now 2026-12-05T12:30:00Z
```

Replace `still-matched` in both paths to explore the other cases:

| Case | Expected result | Exit code |
| --- | --- | --- |
| `still-matched` | Worker still matches the rule | 0 |
| `unmatched` | No match in complete declared coverage; human review candidate | 1 |
| `incomplete` | Required worker scan absent | 2 |
| `unsupported` | Unsupported rule scope | 2 |

Add `--format json`, `--format markdown`, or `--format sarif`. JSON output schema version 2 includes the evaluation clock, source locations, per-rule reasons, coverage issues, exception lifecycle metadata, and the exit code. SARIF 2.1.0 reports source-linked maintenance findings for code scanning; see [SARIF output](docs/SARIF.md). The inputs remain unchanged.

## Supported prototype contract

- `.trivyignore.yaml`: the `vulnerabilities` section with nonempty string `id` and optional `statement`.
- Trivy JSON `SchemaVersion: 2`; legacy synthetic profile `trivy 0.58.0` and controlled real producer `trivy 0.77.0`.
- Empty/null `Results` and `Vulnerabilities` collections are accepted when explicitly present; malformed records are errors, not silently discarded.
- `purls` and `paths` are supported within the [documented scope profile](docs/SCOPES.md). `expired_at` supports strict calendar dates; other sections and unknown rule fields remain **UNSUPPORTED**.
- Required targets, immutable image digests, report hashes, successful producer status, timezone-aware scan timestamps, database digest, and an explicit unfiltered producer assertion.
- All valid targets must use the same scanner/database context.
- Relative manifest paths must stay inside the manifest directory, with symlinks rejected in every path component. Duplicate target names, reused report/metadata paths (including a file used in both roles), and unknown manifest policy fields are rejected.
- Bounded inputs: manifest 1 MiB, ignore YAML 2 MiB, evidence 1 MiB, report 50 MiB. YAML aliases and depth greater than 32 are rejected; duplicate JSON/YAML keys are rejected.

Compatibility is limited to the documented fixture and producer profiles. It is not certification of every Trivy version, platform, or package ecosystem. See the real-scan validation record for the exact images and outcomes.

The December 14 live workflow exercised pinned public Alpine images on amd64 and arm64 and a pinned public Nginx image on amd64. These runs validate those specific producer/review paths; they are not an independent maintainer trial or a complete production release matrix. See [the exact run IDs and hashes](docs/REAL_TRIVY.md).

## Expiry and ownership review

IgnoreDebt reports expired exceptions and overdue ownership reviews separately from scanner matching. An expired rule can still be `STILL_MATCHED`; expiry does not prove remediation.

```sh
uv run ignoredebt check --ignore .trivyignore.yaml --manifest targets.yaml \
  --exceptions exceptions.yaml --format markdown
```

The optional sidecar assigns user/team slugs to stable advisory-and-scope keys, with review dates, reason, and ticket metadata. Date-only expiry is at the **start of the date in UTC**, with Trivy's strict-before boundary. See [the format, migration notes, and runnable example](docs/EXCEPTIONS.md).

Without a sidecar, missing owners are not flagged. With one, expired, unassigned, or overdue exceptions require review. JSON schema is now **2**; input manifest/sidecar schemas remain **1**.

## Target manifest

```yaml
schema_version: 1
policy:
  max_scan_age_hours: 24
targets:
  - name: web-linux-amd64
    image_digest: "sha256:<actual-64-hex-digest>"
    report: scans/web.json
    metadata: scans/web.evidence.json
```

Replace the placeholder with a real digest. The manifest is the user's declaration of complete coverage; IgnoreDebt cannot discover a service omitted from it.

For a release with scan bundles in `web/` and `worker/`, declare each required directory and platform explicitly:

```sh
ignoredebt build-manifest --output targets.yaml --expect web=linux/amd64 --expect worker=linux/arm64
```

For a release matrix that records immutable image digests, use `--expect web=linux/amd64@sha256:<64-hex-digest>` to bind the expected image as well. The builder reads each directory’s single-target `targets.yaml`, checks its platform and any expected digest, and keeps the shortest freshness window. A missing bundle manifest, duplicate name, platform conflict, or digest mismatch exits 2. The expected list must come from the release configuration; the builder cannot discover an omitted target. Run `check` on the resulting manifest to validate the report and evidence files.

For a local consumer CI example using already prepared synthetic bundles, an explicit expected matrix, and fail-closed exit handling, see [prepared evidence review](examples/prepared-ci/README.md).

## Scan a real public image

The `scan` producer supports **Trivy 0.77.0**, an immutable public image reference, and `linux/amd64` or `linux/arm64`. The local database must be provisioned first. This inspects image files; it never starts the image.

```sh
trivy --cache-dir /tmp/ignoredebt-cache image --download-db-only
uv run ignoredebt scan \
  --image 'docker.io/library/alpine@sha256:<actual-image-digest>' \
  --cache-dir /tmp/ignoredebt-cache \
  --output-dir ./scan-bundle
uv run ignoredebt check \
  --ignore .trivyignore.yaml --manifest scan-bundle/targets.yaml --format markdown
```

Replace the digest placeholder. Use `--trivy /absolute/path/to/trivy` if necessary. `scan-bundle` must not exist. A successful bundle contains the unmodified `report.json`, `report.evidence.json`, and `targets.yaml` (JSON is valid YAML).

The wrapper uses an isolated environment and working directory, no user registry credentials, empty config/ignore files, all severities, vulnerability-only scanning, no VEX/Rego/status filtering, and a frozen database. It disables dependency-identification network requests with `--offline-scan`; image retrieval still needs network access. It hashes the database before/after scanning and verifies report repository identity and platform. Evaluation checks the same bindings.

This profile supports public images only. It does not verify all possible scanner coverage, image signatures, or package-detection completeness. Do not mutate the cache or input files during use. Use a separately provisioned trusted Trivy binary and database; the wrapper does not install them.

See [real-scan validation](docs/REAL_TRIVY.md), [TODO](TODO.md), and [improvement suggestions](docs/IMPROVEMENTS.md).

## Manual producer evidence

`produce` hashes an existing report and records explicit user claims. It does **not** run Trivy, verify invocation flags, authenticate the producer, or recover the actual scan timestamp. Use it immediately after a successful trusted scan; do not re-date an old report to make it fresh.

```sh
uv run ignoredebt produce \
  --report scans/web.json \
  --image-digest 'sha256:<actual-64-hex-digest>' \
  --platform linux/amd64 \
  --scanner-version 'trivy 0.58.0' \
  --db-digest 'sha256:<actual-database-digest>' \
  --unfiltered \
  --output scans/web.evidence.json
```

`--unfiltered` asserts that the producer succeeded and retained the finding set required for review. It does not prove that claim. Missing assertion, unknown scanner version, placeholder database digest, invalid report, and an existing output file cause exit 2. There are no invented scanner/database defaults.

Evidence fields are `image_digest`, `platform`, `report_digest`, `completed_at`, `status`, `scanner_version`, `report_format`, `db_digest`, and `filtered_or_suppressed`. Scan timestamps more than five minutes ahead of the review clock are rejected.

Do not use filtered exports to conclude that an exception is stale. Severity/status filters, ignore files, Rego/VEX suppression, and target-selection exclusions can hide relevant findings. Use the controlled `scan` command for a stronger settings and image/platform binding contract. Stored metadata is still unsigned and must come from a trusted producer.

## Verdicts and exit codes

| Verdict | Meaning |
| --- | --- |
| `STILL_MATCHED` | A valid target still contains a matching finding. |
| `UNMATCHED_IN_SCOPE` | No match across complete declared supported coverage. |
| `INCOMPLETE` | Evidence is absent, stale, inconsistent, or invalid. |
| `UNSUPPORTED` | Rule semantics are outside this prototype. |

A known match remains visible when another target is missing, but the overall evaluation is incomplete. Review candidate counts are suppressed whenever the overall evaluation is incomplete.

Exit codes: **0** complete/no unmatched or lifecycle review issues; **1** complete/one or more unmatched candidates or lifecycle issues; **2** incomplete or invalid. Exit 1 is a review signal, not a vulnerability severity score. With `check --format json`, input failures produce a JSON object on stdout, for example `{"error_schema_version":1,"code":"invalid_manifest","exit_code":2}`. Codes identify the failing stage: `invalid_clock`, `invalid_ignore`, `invalid_manifest`, `invalid_exceptions`, or `evaluation_failed`. Parsed evaluations (including missing scan evidence) retain report schema 2. CLI option syntax errors use the standard usage diagnostic.

## Architecture

```mermaid
flowchart TD
    A[Ignore YAML and declared target matrix] --> C[Bounded input parsing]
    B[Scan reports and producer claims] --> C
    C --> D{Evidence integrity, freshness, and coverage complete?}
    D -- No --> E[Incomplete or invalid: exit 2]
    D -- Yes --> F{Supported rule semantics?}
    F -- No --> G[Unsupported rule verdict]
    F -- Yes --> H[Match IDs across declared targets]
    H --> I{Unmatched rules or lifecycle issues?}
    I -- Yes --> J[Review candidates: exit 1]
    I -- No --> K[Complete review: exit 0]
    E --> L[Terminal, JSON, or escaped Markdown]
    G --> L
    J --> L
    K --> L
```

Python, Typer, ruamel.yaml, pytest, Ruff, and mypy. No live network calls or automatic deletion are performed by the review command.

## Review-only patch suggestions

Generate a digest-bound removal suggestion with `ignoredebt suggest`, then check its source/artifact consistency with `ignoredebt verify-patch`. Only fully supported unmatched rules in a complete evaluation qualify. Inputs are never edited, and expiry alone does not make a rule removable.

The bundle preserves surrounding source formatting/comments and refuses stale digests, ambiguous layouts, existing output paths, and owned removals that would orphan metadata. See [commands, constraints, and review steps](docs/PATCHES.md). A successful suggestion is a review artifact, not an applied change or authenticated approval.

## Development

```sh
uv sync --frozen --extra dev
uv run mypy src
uv run ruff check src scripts tests
uv run ruff format --check src scripts tests
uv run pytest
uv build
```

Tests cover the four fixture outcomes, unsafe parsers, stale/wrong-digest evidence, explicit producer claims, source locations, escaping, and packaged CLI behavior. CI tests Python 3.11/3.12; local results should be recorded separately from hosted CI status.

Use one feature branch per change, based on `develop`. Merge the verified feature into `develop` for testing, then promote the tested increment to showcase branch `main` without rewriting history. Delete the merged feature branch. Follow [TODO.md](TODO.md), and keep new matching semantics behind negative, positive, and incomplete-evidence tests.

## Next release gates

- [x] Exercise pinned public Alpine amd64/arm64 and Nginx amd64 scans in the live workflow.
- [ ] Complete an independent real-project release-matrix trial and record participant confirmation.
- [x] Add a controlled producer with explicit settings and report/manifest platform binding.
- [x] Add bounded PURL/path matching with captured Trivy 0.77.0 oracle tests.
- [ ] Extend advanced glob syntax and additional PURL types only with oracle tests.
- [ ] Add authenticated producer provenance if required by users.
- [x] Check the PyPI name endpoint and build/checksum release candidates; neither reserves the name nor approves publication.
- [x] Complete a signed candidate run and independently verify its artifacts; the latest `0.2.0a1` candidate verifies commit `b9a82d2` ([run 50237374024](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/50237374024)), not a publication.
- [x] Enable GitHub private vulnerability reporting on the public repository.
- [x] Confirm security advisory notifications are monitored and the private response path works (December 18 test; see [verification log](docs/VERIFICATION.md)).

The experimental PyPI, npm, and AUR alpha packages are public. GHCR and Marketplace publication remain separate release work; the local action/container definitions do not imply their publication.

## Security and limitations

Treat scan exports as potentially sensitive. Reports escape presentation text and avoid echoing raw parser input, but rule IDs, target names, source filenames, and diagnostic field names remain visible. Use synthetic fixtures in public issues.

On Linux, inputs are read through bounded, no-follow snapshots and checked again before a result is returned. Tested concurrent changes, replacements, and same-byte rewrites cause evaluation to fail. This is not a transaction across all files: changes after the final check, privileged writers, and hostile filesystems remain outside the guarantee. Producer metadata is trusted, unsigned user input. Digest agreement establishes content integrity against those claims, not provenance, exploitability, or real-world remediation. See [the trust contract](docs/TRUST.md).

For a security issue, use **Security → Advisories → Report a vulnerability** on the public repository; do not post private scan reports or credentials publicly. See [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), the [trust contract](docs/TRUST.md), [dependency audit](docs/audits/2026-12-11/README.md), and [artifact verification](docs/RELEASING.md). Release gates remain tracked in [TODO.md](TODO.md).

Before a stable release, complete the [independent maintainer trial](docs/MAINTAINER_TRIAL.md). The experimental `0.2.0a1` candidate is intended to invite that trial and does not claim production validation. The [manual signed-candidate workflow](docs/RELEASING.md#manual-signed-candidate-workflow--no-publication) prepares and verifies artifacts without publishing a release; its validate-only mode stays unsigned.

For registry order, current blockers, and the AUR/npm scope, see the [publishing plan](docs/PUBLISHING.md).

The optional [npm launcher](npm/README.md) invokes a separately installed Python package; npm installation alone does not install IgnoreDebt's Python CLI.
