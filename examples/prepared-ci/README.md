# Review prepared evidence in a consumer CI job

This local example uses **committed fictitious data** and an installed IgnoreDebt
executable. It runs no scanner, downloads nothing, and changes no ignore rule. A
consumer job must already have trusted single-target report/evidence bundles and an
expected target list derived from its release configuration. Use a fresh private
workspace per run: `build-manifest` refuses to overwrite `targets.yaml`.

From this checkout, with Linux, Python 3.11 or 3.12, and frozen development tools:

```sh
uv sync --frozen --extra dev
work=$(mktemp -d)
uv run --frozen python examples/prepared-ci/make_demo.py "$work/ready"
uv run --frozen python examples/prepared-ci/review.py \
  --bundle-root "$work/ready" --cli "$PWD/.venv/bin/ignoredebt" \
  --expect web-linux-amd64=linux/amd64@sha256:1111111111111111111111111111111111111111111111111111111111111111 \
  --expect worker-linux-amd64=linux/amd64@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
  --now 2026-12-05T12:30:00Z
printf 'review exit=%s\n' "$?"
```

Observed on `develop` commit `ac73daf`: `Review status: complete; candidates: 0;
manifest sha256: 062d2ddacbc6624ccc1108b9098dc0336be18e30a090fde0d5fb1c5b44dee486`,
exit **0**. The fixed clock applies only to the historical synthetic fixture. Omit
`--now` when reviewing current evidence.

For the missing-evidence path, use a separate synthetic copy and remove only its
copied worker report:

```sh
uv run --frozen python examples/prepared-ci/make_demo.py "$work/missing"
rm "$work/missing/worker-linux-amd64/scans/worker.json"
uv run --frozen python examples/prepared-ci/review.py \
  --bundle-root "$work/missing" --cli "$PWD/.venv/bin/ignoredebt" \
  --expect web-linux-amd64=linux/amd64@sha256:1111111111111111111111111111111111111111111111111111111111111111 \
  --expect worker-linux-amd64=linux/amd64@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
  --now 2026-12-05T12:30:00Z
printf 'review exit=%s\n' "$?"
```

Expected: `Review status: incomplete; candidates: 0; manifest sha256: ...`, exit
**2**. Tests also cover a changed report, absent expected bundle, and an expected
value containing shell punctuation. The script passes arguments as data without a
shell, never prints raw reports or CLI diagnostics, and limits each CLI call to 30
seconds. It emits only a fixed-vocabulary status, candidate count, and manifest
hash. Exit **1** means a complete review needs human attention, including unmatched
rules or lifecycle flags; exit **2** must block any removal decision. The wrapper
does not create or apply patches.

For a consumer job, replace the demo maker with already approved bundle artifacts
at `<workspace>/<target-name>/targets.yaml`, pass every expected
`NAME=PLATFORM@sha256:DIGEST` from the release matrix, and invoke `review.py` with
a pinned installed CLI path. Keep its exit status as the job status. Share only the
small summary after checking it for project-specific sensitivity; keep raw reports
and evidence under the project's access policy. The manifest hash identifies these
manifest bytes; it does **not** authenticate the producer or prove completeness of
targets omitted from the expected list. Stored evidence and producer settings are
unsigned claims. See the [trust contract](../../docs/TRUST.md) and
[manifest contract](../../README.md#target-manifest).

This example covers **review of prepared evidence only**. It does not implement the
trusted scan job, pin and verify scanner/database downloads, validate private
registry credentials, or upload CI artifacts. Those remain W07 issue #10 gates;
no independent maintainer trial has been performed.
