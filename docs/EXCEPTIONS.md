# Expiry and exception ownership

Exception lifecycle review is separate from scanner matching. An exception can be expired **and** still match a vulnerability. Expiry does not establish a fix, and an assigned owner is not an approval or proof of risk acceptance.

## Trivy expiry field

```yaml
vulnerabilities:
  - id: CVE-2022-48174
    expired_at: 2026-12-31
    purls:
      - "pkg:apk/alpine/busybox"
```

The supported profile accepts quoted or unquoted `YYYY-MM-DD` calendar dates (years 0002–9999). Invalid dates, timestamps, nulls, booleans, and the year-one zero-time sentinel are rejected. No invalid expiry silently becomes indefinite.

Trivy 0.77.0 prunes an exception when its expiry is **strictly before** the current time. For date-only values, the boundary is **midnight UTC at the start of that date**, not the end of the local calendar day. At exact equality it is still active; immediately afterwards it is expired. See the [pinned implementation](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/result/ignore.go).

IgnoreDebt uses that boundary for `expiry_status`: `ACTIVE`, `EXPIRED`, or `NO_EXPIRY`. It deliberately retains expired rules in its review report rather than removing them as Trivy does during suppression. The scan verdict continues to say whether the underlying advisory and scopes match the supplied unfiltered findings.

An expired rule raises `EXPIRED_EXCEPTION`, including when its scan verdict is STILL_MATCHED. It does not automatically generate or apply a deletion patch.

## Optional ownership sidecar

Ownership is stored outside `.trivyignore.yaml` so the native Trivy format is unchanged:

```sh
uv run ignoredebt check --ignore .trivyignore.yaml --manifest targets.yaml --format json
```

Read each decision's `exception.rule_key`, then create `exceptions.yaml`:

```yaml
schema_version: 1
exceptions:
  - rule_key: "sha256:<copy-the-exact-rule-key-from-the-report>"
    owner: "platform-team"
    review_by: 2026-12-20
    reason: "Temporary exception pending the next dependency upgrade"
    ticket: "SEC-123"
```

The placeholder is intentionally not a valid key. Replace it before running:

```sh
uv run ignoredebt check \
  --ignore .trivyignore.yaml --manifest targets.yaml \
  --exceptions exceptions.yaml --format markdown
```

`owner` is a required user/team slug, up to 128 ASCII characters: letters, digits, `@`, `.`, `_`, `/`, `+`, `-`; it must start with a letter, digit, or `@`. No accounts are looked up or contacted.

`review_by` is optional and follows the same strict midnight-UTC date boundary. A past deadline raises `OVERDUE_REVIEW`; no deadline is `NOT_SCHEDULED`, not an error. `reason` and `ticket` are optional bounded printable annotations, not executable instructions or fetched URLs.

Providing a sidecar opts into ownership checks: a rule with no corresponding record is `UNASSIGNED` and raises `MISSING_OWNER`. Without `--exceptions`, ownership is `NOT_TRACKED` and no missing-owner issue is raised. An empty sidecar list deliberately flags all rules as unassigned.

## Stable identities and duplicate advisory IDs

The key hashes a version-1 identity payload containing advisory ID and canonical scopes. PURL identity uses the supported matching normalization; selector order and exact duplicate selectors do not change the key. Expiry, statement, source filename, source line, owner, and annotations are excluded.

Consequently, adding comments or renewing a deadline retains ownership; changing the advisory or scope requires a new record. Different scopes on the same advisory have different keys and may have different owners. This is snapshot tracking, not an ownership history database.

Sidecar parsing rejects:

- Unknown fields, wrong schema, malformed entries, invalid owners/deadlines, and unsafe YAML.
- Duplicate metadata keys.
- Keys no longer present in the ignore file, including after a scope change.
- A record targeting multiple identical scoped rules; deduplicate those rules before assigning metadata.

These are input errors with exit 2. Stale metadata never silently attaches to another scoped exception. Keep the sidecar under the same review policy as the ignore file; the tool cannot authenticate the assigned owner or prevent an author from changing review dates.

## Reports and exit codes

JSON output is now **schema version 2**. Manifest and sidecar input schemas remain version 1. Consumers expecting output schema 1 must update explicitly.

New report fields include `evaluated_at` (UTC), `exception_reviews` (number of rules with lifecycle flags), each rule's `expired_at`, and an `exception` object with its key, owner, expiry/ownership/review statuses, annotations, and flags. Terminal and Markdown show a separate lifecycle section when expiry or ownership applies.

`review_candidates` still counts only unmatched scanner rules and is suppressed on incomplete evaluation. `exception_reviews` remains visible even if evidence is incomplete, because an expired deadline can be known despite missing scans. Multiple lifecycle flags on one rule count as one exception review.

| Exit | Meaning |
| --- | --- |
| 0 | Complete scan evaluation, no unmatched candidate, and no lifecycle review issues |
| 1 | Complete evaluation with unmatched candidates and/or lifecycle issues |
| 2 | Invalid/unsupported input or incomplete evidence, regardless of known lifecycle issues |

All date checks and scan freshness use the same clock. `--now` is for reproducible tests/demos and requires an explicit timezone. Omit it for real reviews; an old clock can misrepresent both scan freshness and exception age.

## Runnable synthetic example

```sh
uv run ignoredebt check \
  --ignore examples/exception-review/ignore.yaml \
  --manifest tests/fixtures/still-matched/targets.yaml \
  --exceptions examples/exception-review/exceptions.yaml \
  --now 2026-12-05T12:30:00Z --format markdown
```

Expected exit **1**: the rule STILL_MATCHED in the worker, but its exception expired and the demo team's review is overdue. The example uses synthetic data and a fixed historical clock; it is not a current security decision.

## Safety and testing

Reports intentionally display owner identifiers and dates. JSON additionally preserves supplied reason/ticket annotations; do not put credentials or private data in them. Human-readable reports escape presentation text and do not execute annotations. Input errors use sanitized diagnostics.

Tests cover quoted/unquoted dates, invalid values, strict equality and timezone offsets, matching despite expiry, missing-scan precedence, optional/unassigned ownership, scoped identity stability, orphaned/ambiguous keys, safe sidecar parsing, and CLI output in all three formats. These tests are based on pinned expiry source semantics; this increment does not claim a new live image scan or authenticated risk-acceptance workflow.
