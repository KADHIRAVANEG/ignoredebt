# IgnoreDebt

Know which vulnerability exceptions still match your release—and when the evidence is incomplete.

IgnoreDebt is a planned local command-line tool for reviewing Trivy vulnerability ignore rules against a declared set of scan reports. It is designed to identify rules that still match findings, highlight unmatched rules for human review, and explain when missing evidence prevents a trustworthy conclusion.

> Project status: design / pre-implementation. No installable release is available yet. Commands, configuration, output examples, repository structure, and milestones below describe the proposed implementation. They are not working features today.

## The problem

Vulnerability exceptions can outlive the dependencies or images that originally needed them. Reviewing them manually becomes harder when a release contains several services or architectures.

For example:

- The web image has been patched.
- The worker image still contains the ignored vulnerability.
- The ignore file is shared by both images.

Looking only at the web scan could lead a reviewer to remove a rule that still matches the worker. An empty report can also be misleading if findings were filtered out or a required scan never ran.

IgnoreDebt's central question is:

Does this rule still match any finding in the complete, supported scan coverage declared for this review?

## Who it is for

- Maintainers using Trivy in container release pipelines.
- DevSecOps engineers reviewing vulnerability exceptions.
- Teams shipping several services or platform-specific images.
- Open-source maintainers who want explainable exception-review evidence.

The first release targets existing exported scan reports. It does not require a cloud account, a live cluster, or application credentials.

## Planned first-release capabilities

- Parse a documented subset of .trivyignore.yaml vulnerability rules.
- Preserve rule identities and source locations.
- Read Trivy vulnerability JSON and scan-producer metadata.
- Check required target coverage, artifact identity, freshness, and supported scan settings.
- Match supported rule IDs and scopes without weakening their meaning.
- Produce terminal, versioned JSON, and CI-friendly Markdown reports.
- Return distinct exit codes for review candidates and incomplete evaluation.
- Keep ignore files and input reports unchanged.

The supported Trivy version, report schema, ignore fields, and path semantics must be documented and tested before tagging v0.1. Unimplemented scope or filtering semantics remain unsupported rather than being approximated.

## Verdicts

| Verdict | Meaning | Review action |
|---|---|---|
| STILL_MATCHED | At least one supplied target contains a supported matching finding. | Retain the rule unless a separate policy decision changes the exception. |
| UNMATCHED_IN_SCOPE | No finding matches across the complete declared, supported evidence set. | Consider removal after reviewing the evidence and target list. |
| INCOMPLETE | Required scans or trustworthy scan context are missing, stale, or inconsistent. | Repair the evidence before considering removal. |
| UNSUPPORTED | The rule or scan uses semantics the matcher cannot evaluate. | Review manually or add tested support. |

Matching and coverage are recorded separately. A worker match remains visible even if another target is missing, but the overall evaluation remains incomplete. A partial run must never produce an apparently clean review.

UNMATCHED_IN_SCOPE is limited to the declared targets and supplied evidence. It does not prove that the vulnerability is fixed everywhere or that an exception is universally unnecessary.

## How it is intended to work

```mermaid
flowchart TD
    A["Ignore rules (.trivyignore.yaml)<br/>+ Target manifest (targets.yaml)<br/>+ Scan reports & producer metadata"] --> B["Validate formats & bind reports<br/>to artifact identities"]
    B --> C["Check required coverage,<br/>freshness & scan settings"]
    C --> D["Match supported rules against<br/>findings in declared scope"]
    D --> E["Emit explainable verdicts<br/>(Terminal / JSON / Markdown)"]
```

The proposed implementation separates parsing, evidence validation, matching, and reporting. Renderers consume decisions; they do not implement independent matching logic.

## Proposed usage

These commands are interface proposals, not installation or execution instructions for a released package.

ignoredebt check \
  --ignore .trivyignore.yaml \
  --manifest targets.yaml

ignoredebt check \
  --ignore .trivyignore.yaml \
  --manifest targets.yaml \
  --format json

ignoredebt check \
  --ignore .trivyignore.yaml \
  --manifest targets.yaml \
  --format markdown

### Proposed target manifest

schema_version: 1
policy:
  max_scan_age_hours: 24
targets:
  - name: web-linux-amd64
    image_digest: "sha256:<actual-64-hex-digest>"
    report: scans/web.json
    metadata: scans/web.evidence.json
  - name: worker-linux-amd64
    image_digest: "sha256:<actual-64-hex-digest>"
    report: scans/worker.json
    metadata: scans/worker.evidence.json

Digest placeholders must be replaced with actual artifact identities. Report paths resolve relative to the manifest within an explicitly permitted input root. Duplicate targets and missing referenced files are validation failures.

### Required scan context

Each report needs producer metadata recording:

- Immutable image identity and platform.
- Report content digest.
- Scan completion time and successful producer status.
- Scanner version and report format.
- Vulnerability database identity and relevant metadata.
- Effective scan scope and filtering/suppression settings.

The supported producer recipe must retain the finding set needed for matching. Severity, status, ignore-file, Rego, VEX, or target-selection behavior that removes relevant evidence must be accounted for; otherwise the result is incomplete.

Metadata is a producer claim, not independent proof that a scan was honest. The first version relies on a trustworthy producing workflow and does not authenticate provenance cryptographically. A report hash detects disagreement with a supplied digest; it does not identify who created the report.

### Illustrative output

The identifiers below are fictional demo labels, not real advisory IDs.

Rule              Verdict              Evidence
DEMO-FINDING-A    STILL_MATCHED        worker-linux-amd64
DEMO-FINDING-B    UNMATCHED_IN_SCOPE   no matches in 2 required targets
DEMO-FINDING-C    UNSUPPORTED         unsupported rule scope

Evaluation: incomplete
Review candidates: 1
Exit code: 2

An incomplete overall result does not hide known matches. It blocks a clean-review claim; removal suggestions must exclude rules affected by unsupported or missing evidence.

### Proposed exit codes

| Code | Meaning |
|---|---|
| 0 | Evaluation completed with no unmatched rules requiring review. |
| 1 | Evaluation completed and found one or more review candidates. |
| 2 | Invalid input, execution error, unsupported required semantics, or incomplete evidence. |

Code 2 takes precedence when findings and uncertainty coexist. Code 1 is a review signal; teams decide whether it should block their pipeline.

## Scope and limitations

IgnoreDebt reviews exception evidence. It does not replace Trivy, discover new vulnerabilities, prove exploitability, or certify an image as secure.

The planned MVP excludes automatic exception deletion, live registry fetching, hosted report uploads, Rego/VEX evaluation, other scanners, and unrestricted ignore-format support.

A target omitted from the manifest cannot be discovered from its absent scan. Maintainers must review the target list itself. Scan freshness and scanner coverage also limit every result.

Trivy already provides ignore and filtering mechanisms. IgnoreDebt's proposed contribution is explaining exception matches across a declared target matrix, rather than duplicating expiration reminders. See the official Trivy filtering documentation.

## Technology and proposed repository structure

The proposed stack is Python, Typer, ruamel.yaml in safe parsing mode, pytest, Ruff, and type checks for the decision core. Pin supported Python and dependency versions when bootstrapping implementation.

ignoredebt/
├── src/ignoredebt/
│   ├── cli.py
│   ├── models.py
│   ├── parsers/
│   ├── evidence.py
│   ├── coverage.py
│   ├── matcher.py
│   └── reports/
├── tests/
│   ├── fixtures/
│   ├── unit/
│   ├── integration/
│   └── golden/
├── examples/
├── docs/
├── pyproject.toml
└── README.md

This tree is a design proposal. Installation and development commands will be added after the package skeleton and dependency configuration exist. The core fixture-based demo should need neither Docker nor Trivy at runtime; generating real scan fixtures is a separate step.

## Build roadmap

Planning estimate: 30–45 focused hours, excluding time waiting for external feedback. Milestones are unchecked because implementation has not started.

| Milestone | Deliverable | Acceptance gate | Hours |
|---|---|---|---|
| M0: contracts | Supported formats, evidence schema, verdicts, and four synthetic cases. | Every case has an agreed expected outcome. | 4–6 |
| M1: ingestion | Rule/report parsing, source locations, and evidence validation. | Missing, inconsistent, or filtered evidence cannot pass. | 7–10 |
| M2: matching | Supported rule scopes and complete-matrix checks. | Worker match prevents an incorrect removal candidate. | 8–12 |
| M3: delivery | CLI, deterministic JSON, terminal, and Markdown reports. | Packaged CLI returns documented results and exit codes. | 6–9 |
| M4: first release | Installation docs, producer recipe, CI example, and external trial. | Another maintainer runs the examples independently. | 5–8 |

### First implementation task

Create four fixture directories before implementing the matcher:

1. still-matched: web is clear; worker still matches.
2. unmatched: every required supported scan is present; none matches.
3. incomplete: one required scan is absent.
4. unsupported: a rule contains semantics outside the supported subset.

Each fixture needs ignore input, target manifest, scan evidence, and expected output. Keep the data synthetic, record supported scanner semantics, and use real-format advisory IDs only when testing their actual parsing behavior.

## Test and release checklist

- [ ] A matching worker keeps the rule visible even when web is clear.
- [ ] An unmatched rule becomes a candidate only with complete relevant evidence.
- [ ] Missing, failed, stale, wrong-digest, filtered, or incompatible scans prevent a clean result.
- [ ] Unsupported scoped rules never become broader ID-only rules.
- [ ] Duplicate IDs with different scopes retain separate source identities.
- [ ] Empty reports distinguish legitimate zero findings from missing/failed production.
- [ ] YAML tags, oversized inputs, malformed JSON, unsafe paths, and ambiguous records fail safely.
- [ ] JSON and Markdown outputs preserve reason codes and escape untrusted text.
- [ ] Credentials and sensitive canaries stay absent from stdout, stderr, and reports.
- [ ] Unit, integration, golden-output, lint, and type checks pass.
- [ ] A clean package installation runs the documented synthetic examples.
- [ ] Supported versions, schema, limitations, and troubleshooting are documented.
- [ ] Project naming, package availability, dependencies, and license are reviewed.
- [ ] At least one external maintainer completes an independent trial.

Do not claim these checks pass until the corresponding implementation and test evidence exist.

## Intended CI integration

The future consumer workflow should:

1. Declare the complete expected release matrix in reviewed configuration.
2. Produce every required scan using the supported pinned recipe.
3. Preserve successful producer status, filtering context, and artifact bindings.
4. Run the trusted IgnoreDebt release against the gathered evidence.
5. Publish only the safe exception-review summary.

Use base-revision policy for pull-request gating where appropriate, and surface edits to coverage policy separately. Do not run untrusted candidate code in a privileged workflow merely to generate the report.

## Contributing and security

Before the first release, useful contributions include supported-format fixtures, ambiguous matching cases, report wording, and evidence-contract feedback. Every new scope feature should include a positive case, negative case, and unsupported/incomplete case.

Use synthetic inputs in public issues. Do not attach registry credentials or private scan reports. A dedicated private vulnerability-reporting route must be configured and documented before an implementation is published.

## Future direction

Potential follow-ups include additional tested Trivy scope fields, bounded review-only patch generation, and an opt-in artifact-fetching adapter. Patch generation must be bound to the original ignore-file digest and preserve surrounding content.

Begin with repeat local use before considering exception ownership, team review history, other scanners, or a hosted service. Track independent successful runs, misunderstood verdicts, false review candidates, and use on a second release. Stars alone do not demonstrate that the workflow is useful.

## License

License selection is pending. Apache-2.0 is a candidate for the future implementation, subject to the maintainer's choice and dependency review. This README does not grant a software license; add the chosen LICENSE file before describing a published implementation as open source.
