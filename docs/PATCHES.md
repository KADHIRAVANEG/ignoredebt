# Review-only patch suggestions

`suggest` generates a removal-only unified diff for human review. It never applies the patch, rewrites the ignore file, edits ownership metadata, runs Git, or deletes an input file.

## Generate a suggestion

First obtain the exact original file digest:

```sh
python3 -c 'import hashlib,pathlib; print("sha256:" + hashlib.sha256(pathlib.Path(".trivyignore.yaml").read_bytes()).hexdigest())'
```

Copy that value into the next command; the placeholder below is not valid:

```sh
uv run ignoredebt suggest \
  --ignore .trivyignore.yaml --manifest targets.yaml \
  --expected-digest 'sha256:<actual-original-file-digest>' \
  --output-dir ./exception-review
```

The output directory must not exist. Use fresh, complete evidence for an actual review. `--now` is available only for reproducible demos/tests; it changes the freshness and lifecycle clock and must not be used to make stale evidence appear current.

A successful nonempty suggestion exits **1**, following the existing review-needed convention, and creates:

- `exception-review/review.patch`: a standard unified diff with the original digest in a comment header.
- `exception-review/review.json`: version-1 review metadata containing original/candidate/patch digests, evaluation time, removed rule IDs/source lines/scoped keys, and evaluated input digests.

No candidate replacement file is written. The bundle may contain private statements or comments from the ignore file; it is a local artifact, not automatically uploaded. The new directory is private on platforms honoring POSIX modes.

## Eligibility

Only supported rules with the verdict `UNMATCHED_IN_SCOPE` qualify. Generation requires a **complete overall evaluation**, including all declared scans and supported rules. There are no partial suggestions when another required target or rule remains uncertain.

Expiry, an overdue review, or a missing owner does not establish that a finding disappeared. A rule that STILL_MATCHED is never removed merely because its exception expired. Conversely, a genuinely unmatched rule may be suggested even if its exception also has a lifecycle flag.

Exit behavior:

| Code | Meaning |
| --- | --- |
| 0 | Complete evaluation with no removal candidates or lifecycle issues; no bundle |
| 1 | Review needed: either a nonempty suggestion bundle, or lifecycle-only issues with no removal patch |
| 2 | Invalid/stale/unsupported/incomplete inputs, unsafe layout, ownership conflict, or output failure |

If no removal patch is generated, use `check` to inspect lifecycle issues. An existing output path is refused even if there would be no candidates.

## Ownership sidecar

Pass the same optional ownership file used during review:

```sh
uv run ignoredebt suggest --ignore .trivyignore.yaml --manifest targets.yaml \
  --exceptions exceptions.yaml --expected-digest 'sha256:<actual-digest>' \
  --output-dir ./exception-review
```

This version refuses the entire suggestion if any proposed removal has an ownership record, because removing only the ignore entry would leave that record orphaned. Review/edit both files manually for those cases. Unassigned candidates can still be suggested if metadata is otherwise valid.

If the sidecar is omitted, the command cannot discover it. A reviewer remains responsible for external metadata and repository policy. A future paired-file patch feature needs its own preservation and binding tests.

## Formatting and comments

The generator uses source locations and YAML node spans; it does not reserialize the document. It checks that retained rules have the same parsed semantics after the edit.

Supported layout: block-style root mapping and block-style vulnerability list, with each selected entry written as a block mapping whose first key is `id` on the list-dash line. Literal `paths`/`purls` arrays within those entries are supported. Source filenames must contain only ASCII letters, digits, `.`, `_`, or `-`.

Surrounding full-line comments, blank lines outside the selected entry span, retained rules, Unicode text, and LF/CRLF endings are preserved. Inline comments and comments inside the deleted rule body are removed with that body. Multiline scalar statements are removed as a unit, including their literal body text. Files without a final newline produce standard diff markers.

Flow-style documents/entries, alternate dash/key layouts, bare-CR endings, unsupported semantics, and source symlinks are refused rather than reformatted. Removing every entry leaves a valid empty/null `vulnerabilities` section with surrounding comments intact.

At most 10,000 removals can be included in a bundle. Ignore-file and existing evidence size limits continue to apply.

## Verify before approving

```sh
uv run ignoredebt verify-patch \
  --ignore .trivyignore.yaml --bundle ./exception-review
```

Verification checks the **current source bytes**, declared removal identities, patch digest, candidate digest, and exact reconstruction of the removal-only diff. Changed source comments or line endings invalidate the original digest just as changed rules do. Missing/partial artifacts, duplicate removal records, and symlinked artifacts are rejected. The verifier does not invoke Git or apply any edit.

Diff paths are relative to the **ignore file's directory** and contain its basename. A reviewer can independently inspect applicability from that directory:

```sh
git apply --check /absolute/path/to/exception-review/review.patch
```

That Git check is optional and read-only. Any subsequent application is a separate human decision. Regenerate the suggestion after changing the source; do not use fuzz or force to bypass binding.

## What verification does not prove

The metadata and hashes are unsigned. Someone able to rewrite all artifacts can forge a different self-consistent bundle. Verification establishes source/patch consistency, not authenticated provenance or current removal eligibility.

`verify-patch` does not rerun scans, reload referenced evidence, recheck freshness, or authenticate owners. Rerun `check`/`suggest` with current evidence before approving an older artifact. Input-digest records and evaluation time are review context, not independently verified attestations.

Generation checks input signatures and bytes between evaluation and publication, including the ignore file, manifest, reports, metadata, and supplied ownership file. Inputs must remain stable: this is not a transaction across all files or a guarantee against privileged writers. Output files are staged in a private directory and published with a no-replace atomic rename. A failure before publication leaves no final bundle, though process termination can leave a staging directory. A parent-directory sync failure after publication can report failure with a complete destination present; inspect it before retrying. See [the filesystem trust contract](TRUST.md).

## Tests

Tests apply generated diffs with Git **only inside throwaway test directories** and compare resulting bytes with expected candidates. Coverage includes surrounding comments, CRLF, Unicode, multiline statements, missing final newline, removing all entries, distinct scoped duplicates, matched-rule retention, stale/missing evidence, wrong digests, source changes during generation, artifact tampering, ownership conflicts, and output overwrite refusal.

These tests demonstrate patch behavior, not vulnerability remediation. The regular CLI never applies a patch.
