# PURL and path scope compatibility

IgnoreDebt supports the following **bounded subset of Trivy 0.77.0 semantics**. It does not claim full doublestar or all-package-type compatibility. Unknown rule syntax is UNSUPPORTED, never silently widened into an ID-only rule.

## Rule example

```yaml
vulnerabilities:
  - id: CVE-2022-48174
    purls:
      - "pkg:apk/alpine/busybox"
    paths:
      - "**/package.json"
      - "alpine*"
```

Use your actual advisory, package, and report paths. This is a syntax example, not a recommendation to ignore that advisory. A rule must match the finding ID **and** its PURL scope **and** its path scope. Alternatives within each list use OR. Empty, null, or omitted lists impose no constraint, as in the pinned Trivy implementation.

## PURLs

Supported package types: `apk`, `deb`, `rpm`, `npm`, `pypi`, `maven`, `golang`, `generic`.

- Match type, namespace, and name after pinned Go-compatible normalization.
- An omitted version accepts any version; a supplied version must match exactly.
- Constraint qualifiers are a subset: each supplied key/value must occur in the finding; extra finding qualifiers are allowed.
- An omitted subpath accepts any subpath; a supplied subpath must match exactly.
- Percent-encoded components are decoded. A plus is a literal plus, not a space.
- Follow Trivy's casing rules: for example, APK names/namespaces are lowercased; PyPI underscores become hyphens and names become lowercase. PyPI dots are not silently converted to hyphens by this compatibility profile. Maven names are case-sensitive.
- Unsupported types, malformed encoding, duplicate qualifiers, raw whitespace, invalid subpaths, oversized strings, and malformed scope lists remain unsupported/unresolved.

The packageurl-python parser is used with its automatic ecosystem normalization disabled. IgnoreDebt applies the selected Trivy/packageurl-go normalization itself to avoid accidentally changing matching semantics.

**Missing finding PURL:** Trivy's `matchPURL` returns true for a nil target PURL, even when a PURL constraint exists. IgnoreDebt preserves that behavior, conservatively retaining an exception when the other constraints match. A malformed non-null PURL is different: if it prevents evaluating a relevant finding, the rule becomes INCOMPLETE unless another finding already establishes a match. No removal candidate is generated from that uncertainty.

## Paths

A path constraint is checked against **either** `Results[].Target` or `Vulnerabilities[].PkgPath`. A package path is not the manifest target name or necessarily a host filesystem path.

Supported patterns:

| Syntax | Meaning |
| --- | --- |
| literal | Exact, case-sensitive character match |
| `*` | Zero or more characters within one slash-separated segment |
| `?` | One character within one segment |
| `**` as a whole segment | Zero or more segments, including nested paths |
| `[ab]` | One ASCII letter or digit from a simple class of 2–8 characters |

Examples: `app/*.json`, `**/package.json`, `lib/**/component.jar`, `app/**`, `app/file[ab].json`.

No path normalization, basename fallback, case folding, or host filesystem access occurs. Leading slashes and `./` remain significant. Dot-prefixed paths are not automatically excluded. Trivy uses empty strings for absent paths; an empty literal or recursive pattern can therefore match an absent path. The oracle corpus covers that behavior.

Character-class ranges or negation (`[a-c]`, `[!a]`), brace alternatives (`{a,b}`), backslash escapes, and partial-segment double stars (`foo**bar`) are deliberately unsupported. They are not interpreted as literals or approximated with Python `fnmatch`.

Limits: up to 64 selectors per field, 1,024 characters and 64 segments per path pattern; 4,096 characters and 256 segments per target path; 4,096 characters per PURL. Evaluation uses bounded iterative dynamic programming and bounded caches rather than recursive wildcard backtracking.

## Coverage, malformed metadata, and duplicate IDs

Coverage must still be complete before a rule can become UNMATCHED_IN_SCOPE. Known matching findings remain visible if another target is missing, while the overall run remains incomplete.

Malformed result/package path types and malformed identifier containers invalidate the report instead of dropping findings. Unresolved relevant PURL/path semantics produce INCOMPLETE, including exit 2 and zero review candidates overall. Duplicate advisory IDs with different scopes remain separate rules identified by source line.

Expiry now supports the strict calendar-date profile described in [EXCEPTIONS.md](EXCEPTIONS.md). Matching stays separate from expiry: an expired rule may still match a finding.

## Verification and reproduction

The fixture `tests/fixtures/scopes/trivy077-oracle.json` contains **45 synthetic input cases with outcomes actually observed from the Trivy 0.77.0 binary**. It covers versionless/exact/mismatched PURLs, namespaces, qualifiers, encoding, subpaths, missing PURLs, path sources, recursive globs, slash/case behavior, simple bracket classes, and combined constraints. Normal pytest runs compare IgnoreDebt against those captured outcomes without requiring Trivy.

To independently rerun Trivy's filtering over that corpus:

```sh
uv run python scripts/verify_scope_oracle.py --trivy /absolute/path/to/trivy
```

This executes `trivy convert --ignorefile` on synthetic reports with an isolated environment and empty config. It performs no image scan, needs no vulnerability database, and verifies rather than rewrites expected outcomes. The earlier [real-image reports](REAL_TRIVY.md) also have a combined PURL/path regression.

Authoritative implementation references:

- [Trivy ignore matching](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/result/ignore.go)
- [Trivy PURL constraints](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/purl/purl.go)
- [Trivy vulnerability filter call site](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/result/filter.go)

The tested subset and corpus are finite. Add positive, negative, malformed, and upstream-oracle cases before expanding the compatibility claim.
