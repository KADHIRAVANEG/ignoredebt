# Complete-review baseline comparison prototype

This is a local design prototype for roadmap issues #8 and #9. Run `python scripts/compare_review_baseline.py --baseline old.json --current new.json --format json` or choose `--format terminal`. It reads caller-supplied review snapshots; they are not authenticated by this script. It does not change the released `ignoredebt check` CLI, its schema-2 output, verdicts, or removal behavior.

## Versioned input

Each input is a JSON envelope with `schema_version: 1`, a complete `review` object from `check --format json` (schema 2), and a `basis` object. The basis has `max_scan_age_hours` and a nonempty list of at most 256 targets. Each target requires `name`, `platform`, `image_digest`, `scanner_version`, `db_digest`, `report_format: "json"`, and `filtered_or_suppressed: false`.

The basis must come from the same manifest and validated evidence used to produce the review. This prototype does not create or authenticate that binding. Stored evidence remains unsigned under [the trust contract](TRUST.md). Do not use an untrusted envelope to establish removal eligibility.

The comparator accepts complete reviews only. It checks schema versions, valid/total target count, empty coverage issues, candidate count consistency, unique rule identities, and supported complete verdicts. The comparison basis must match on target names, platform, image digest, scanner version, database digest, report format, suppression state, and freshness policy. Report digests are omitted from compatibility because observations can change while the declared comparison basis stays the same. The original `check` run remains responsible for validating each report digest and freshness.

## Output and safety

The default output is a separate schema-1 JSON document. `status: "comparable"` has deterministic `changes` and exits 0. Invalid or incomplete inputs and incompatible bases yield `status: "blocked"`, reason codes, an empty change list, and exit 2 in both formats. A blocked comparison never inherits or upgrades a prior complete verdict. The terminal format shows the same status and source-linked changes, replacing control characters in caller-supplied IDs, filenames, and target names. Both formats may expose those identifiers; keep private snapshots and output under the same access policy. Neither format establishes producer provenance.

Rule identity uses the scoped `exception.rule_key`, source file and line, and advisory ID from the schema-2 review. A moved rule appears as removed and added. A disappeared rule is `rule_removed_from_current`, not a claim that the vulnerability was fixed. Changes distinguish new unmatched review signals, resolved signals that are still matched, unchanged unmatched signals, unchanged matches, and newly added matches. None is a removal recommendation. No report content, package path, PURL, or finding body is emitted.

The synthetic golden scenarios in `tests/fixtures/baseline/scenarios.json` exercise unchanged, new, resolved, removed, incomplete, and incompatible cases through the executable. Further work would need a trusted producer for the version-1 envelope, independent review, and integration checks before this could become a supported CLI feature.
