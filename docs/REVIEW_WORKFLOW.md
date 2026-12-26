# Reproduce a review from synthetic fixtures

This walkthrough uses the committed, fictitious fixtures and the installed CLI from
this source checkout. It does not run Trivy or inspect a production image. From the
repository root, on Linux with Python 3.11 or 3.12:

```sh
uv sync --frozen --extra dev
for case in still-matched unmatched incomplete unsupported; do
  uv run --frozen ignoredebt check \
    --ignore "tests/fixtures/$case/.trivyignore.yaml" \
    --manifest "tests/fixtures/$case/targets.yaml" \
    --now 2026-12-05T12:30:00Z --format json
  printf '%s exit=%s\n' "$case" "$?"
done
```

Each invocation prints a schema-2 JSON report followed by its captured process exit
code. The fixed `--now` is only for these historical fixtures; use the real clock for
an operational review. On source commit `ac73daf` (the `develop` base), the built
`0.2.0a2` wheel installed into the resolved development environment produced:

| Fixture | Exit | Evaluation | Rule verdict at `.trivyignore.yaml:2` | Review candidates | What to inspect next |
| --- | ---: | --- | --- | ---: | --- |
| `still-matched` | 0 | complete | `STILL_MATCHED` (`DEMO-FINDING-A`, worker target) | 0 | Keep the exception under review while the finding persists. |
| `unmatched` | 1 | complete | `UNMATCHED_IN_SCOPE` (`DEMO-FINDING-B`) | 1 | Check the declared target matrix and current evidence before considering a policy change. |
| `incomplete` | 2 | incomplete | `INCOMPLETE` (`DEMO-FINDING-B`) | 0 | Regenerate the missing worker report and metadata, then rerun the review. |
| `unsupported` | 2 | incomplete | `UNSUPPORTED` (`DEMO-FINDING-C`) | 0 | Inspect the unsupported `paths` scope; do not infer an unmatched rule. |

The incomplete fixture reports `worker-linux-amd64` with missing `worker.json` and
`worker.evidence.json`. The unsupported fixture's rule reason is `unsupported or
invalid paths scope`. JSON `decisions[].source` gives the file and line; `reasons`
and `targets.coverage_issues` explain uncertainty. A complete unmatched result means
no match **within complete declared, supported coverage**. It is a human review
signal, not proof of remediation or of coverage outside the manifest. See the
[evidence trust contract](TRUST.md) and [supported scopes](SCOPES.md).

## Review a proposal without editing the policy

Only the complete unmatched fixture qualifies for a removal suggestion. This
example places the bundle in a new temporary directory and checks its integrity:

```sh
ignore=tests/fixtures/unmatched/.trivyignore.yaml
manifest=tests/fixtures/unmatched/targets.yaml
digest=$(python3 -c 'import hashlib,pathlib,sys; print("sha256:" + hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$ignore")
work=$(mktemp -d)
uv run --frozen ignoredebt suggest --ignore "$ignore" --manifest "$manifest" \
  --expected-digest "$digest" --output-dir "$work/review" \
  --now 2026-12-05T12:30:00Z
printf 'suggest exit=%s\n' "$?"
uv run --frozen ignoredebt verify-patch --ignore "$ignore" --bundle "$work/review"
printf 'verify exit=%s\n' "$?"
```

Observed: `suggest` exited **1** and printed `Review bundle generated; no inputs
changed.` It wrote `review.patch` and `review.json`; the patch proposed removing
`DEMO-FINDING-B` from the fixture's `.trivyignore.yaml:2`.
`verify-patch` exited **0** and printed `Source/patch integrity verified.
Reevaluate evidence before approval; no edits applied.` Inspect the diff and
metadata before any human approval. Verification checks source/patch consistency,
not fresh scan evidence, trusted ownership, or actual remediation. Neither command
applies a policy change. The temporary directory can be removed after review; see
[patch constraints](PATCHES.md).

## Expiry and ownership are separate

```sh
uv run --frozen ignoredebt check \
  --ignore examples/exception-review/ignore.yaml \
  --manifest tests/fixtures/still-matched/targets.yaml \
  --exceptions examples/exception-review/exceptions.yaml \
  --now 2026-12-05T12:30:00Z --format json
```

This synthetic sidecar example exited **1** with `STILL_MATCHED`, zero unmatched
review candidates, and one lifecycle review. Its rule is expired and the assigned
demo team's review date is overdue. Expiry and ownership metadata do not change
the vulnerability match, establish risk acceptance, or authorize removal. See
[exception lifecycle rules](EXCEPTIONS.md).
