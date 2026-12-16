# Independent maintainer trial

This checklist prepares a trial. It is not evidence that a trial has happened. Complete [the report template](trials/TEMPLATE.md) with observed results before closing the release gate.

An [author-operated internal rehearsal](trials/2026-12-16-internal-rehearsal.md) exercised the checklist's technical cases on public-image evidence. Its PARTIAL result does not close this independent trial.

## Participant and scope

- [ ] Recruit a developer who maintains a project using Trivy and did not implement IgnoreDebt. The author must not operate the trial for them.
- [ ] Agree on one real project release matrix: every expected image digest, platform, component, and release variant. Record the matrix's source, such as the project's release configuration.
- [ ] Get permission to inspect the images and retain sanitized trial results. Raw reports, credentials, private image references, and application data stay with the maintainer unless separately approved for sharing.
- [ ] Give the participant the README, exact candidate source SHA, supported Linux/Python/Trivy profile, and this checklist.
- [ ] Record any assistance. An installation or verdict that required author intervention needs a fresh independent rerun after documentation or code fixes.

The matrix must be independently enumerated. IgnoreDebt cannot detect a target omitted from the manifest; deleting a target entry is not a valid test of missing-evidence detection.

## Install and identify the candidate

- [ ] Record OS, filesystem, architecture, Python, uv, Trivy version/checksum, source SHA, and installation method. Use a real directory path without symlinked parents.
- [ ] Check out the agreed full SHA and follow the README from a clean environment. Example for a source trial:

```sh
git checkout --detach FULL_AGREED_COMMIT_SHA
uv sync --frozen --extra dev
uv run --frozen ignoredebt --help
```

- [ ] If using signed candidate artifacts, independently verify every artifact against the agreed SHA and workflow identity using [RELEASING.md](RELEASING.md). Unsigned source trials are allowed, but do not count as signed-artifact verification.
- [ ] Record setup time, failed instructions, and every undocumented assumption. No specific performance or time-saving target is assumed.

## Capture a real matrix

- [ ] Use checksum-verified Trivy 0.77.0 and a dedicated prepared database cache. Keep the cache unchanged throughout capture.
- [ ] Resolve each image to its immutable repository digest. The current controlled producer supports public images; private-registry trials require separate credential support and cannot be claimed supported here.
- [ ] For each target, run the controlled producer with a distinct new output directory. For example, replace the uppercase arguments with real values:

```sh
uv run --frozen ignoredebt scan \
  --image PUBLIC_REPOSITORY_AT_SHA256_DIGEST \
  --platform linux/amd64 \
  --trivy /absolute/path/to/verified/trivy \
  --cache-dir /absolute/path/to/dedicated-cache \
  --output-dir /absolute/path/to/trial/web
```

- [ ] Assemble `targets.yaml` using every expected target, each report/evidence pair, and relative paths inside the manifest directory. Compare entries against the independently enumerated matrix, including platforms. See [REAL_TRIVY.md](REAL_TRIVY.md).
- [ ] Retain each bundle's producer settings, actual image identity, database digest, report digest, and timestamps. All target evidence must share the supported scanner/database context and remain fresh.
- [ ] Preserve an unchanged copy of the application's ignore file and record its hash. Keep originals outside mutation-test copies.

## Validate decisions independently

Run against fresh evidence with the real clock; do not use `--now` to conceal stale evidence:

```sh
uv run --frozen ignoredebt check \
  --ignore /absolute/path/to/trial/.trivyignore.yaml \
  --manifest /absolute/path/to/trial/targets.yaml --format json
```

- [ ] Capture stdout, stderr, and exit status. Exit 0 means no review issues, 1 means review candidates/lifecycle issues, and 2 means incomplete, unsupported, or invalid evaluation. Inspect the per-rule verdict, not only the exit code.
- [ ] Independently inspect unfiltered Trivy results and supported matching scopes for each tested rule. Record expected and actual matching targets.
- [ ] Demonstrate a genuine still-matching application exception. A rule matching any required target must not become an unmatched candidate.
- [ ] Demonstrate a genuine stale exception against complete real coverage, preferably a historical exception after an image upgrade. Confirm its supported scope is absent from every required target. If none exists, mark this case NOT OBSERVED and keep the trial gate open rather than fabricating success.
- [ ] Confirm expiry, ownership, and overdue review flags do not turn a still-matching finding into proof of remediation. Mark unused optional features NOT EXERCISED.
- [ ] Explain in the participant's own words why a complete unmatched result is a human-review candidate and why producer assertions remain unsigned claims.

## Failure and patch checks — copies only

Keep every expected manifest entry while testing missing or changed evidence. Recreate a clean copy for each case.

| Case | Action on a disposable copy | Required behavior |
| --- | --- | --- |
| Missing report | Remove one report but retain its target entry | Exit 2; no complete unmatched suggestion |
| Tampered report | Change report bytes without rebinding evidence | Exit 2; digest/integrity failure |
| Stale evidence | Use genuinely stale evidence or change a copied timestamp | Exit 2; no freshness bypass |
| Unsupported scope | Add an unsupported field/glob in a copied rule | Unsupported/incomplete; no removal suggestion |
| Existing output | Request a patch in an existing directory containing a marker | Refuse publication; marker unchanged |
| Stale patch source | Change the copied ignore file after generating its patch | `verify-patch` rejects it |

- [ ] Record each outcome and exact command. A controlled copied-input mutation is a safety test, not evidence about the real application's vulnerability status.
- [ ] For supported unmatched rules, generate a patch using the expected original digest:

```sh
sha256sum /absolute/path/to/trial/.trivyignore.yaml
uv run --frozen ignoredebt suggest \
  --ignore /absolute/path/to/trial/.trivyignore.yaml \
  --manifest /absolute/path/to/trial/targets.yaml \
  --expected-digest sha256:HEX_FROM_SHA256SUM \
  --output-dir /absolute/path/to/new-review-bundle
uv run --frozen ignoredebt verify-patch \
  --ignore /absolute/path/to/trial/.trivyignore.yaml \
  --bundle /absolute/path/to/new-review-bundle
```

- [ ] Inspect the patch manually. Confirm it removes only eligible blocks, preserves other bytes, and changes no original input. Existing ownership metadata can intentionally block removal to avoid orphaning a sidecar; record that limitation.
- [ ] Do not apply a patch, merge a change, or remove a real security exception as part of this trial.

## Completion and handoff

- [ ] Participant completes the report, including failed cases, assistance, limitations, and sanitized evidence references.
- [ ] Maintainer triages every unsafe candidate or misleading complete result as a release blocker. Fixes require rerunning affected safety checks and the real matrix on the final candidate SHA.
- [ ] Independent participant confirms all required cases passed on that SHA, without undocumented author assistance. Missing required cases mean PARTIAL, not PASS.
- [ ] Repository maintainer records the report and participant confirmation with consent, and links them from TODO.md/VERIFICATION.md. A prepared checklist, author-run demo, or AI-generated report does not close the trial gate.
