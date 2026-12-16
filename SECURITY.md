# Security policy

IgnoreDebt 0.1.0 is a pre-release review tool. Only the current `main` source is maintained; no published release or response-time SLA is promised. Supported filesystem operations currently require Linux, Python 3.11/3.12, regular files, and a local filesystem supporting no-replace rename and hard links.

## Reporting a vulnerability

This repository is public. Report a vulnerability through the repository's **Security → Advisories → Report a vulnerability** flow. GitHub private vulnerability reporting was enabled and verified through its repository API on December 16, 2026. Do not include credentials, customer scans, or exploitable production details in public issues or pull requests.

The maintainer must still confirm that security advisory notifications are monitored and test the response path before package publication. No separate security email address is advertised.

Include the affected commit, operating system, minimal redacted inputs, exact command, observed/expected behavior, and impact. Changes to coverage verdicts, input integrity, output replacement, parser resource bounds, or command injection warrant security review. Dependency findings belong in a private report when they contain an exploitable project-specific reproducer.

## Trust and safe operation

Read [the trust contract](docs/TRUST.md) before integrating a result into CI. A complete result describes the declared target matrix and the captured evidence. It does not establish that the matrix is exhaustive or that the producer assertions are truthful. Stored metadata is unsigned. Hashes detect inconsistency, not a forged report and metadata produced together.

Run controlled scans in an isolated, unprivileged worker with trusted Trivy binaries and databases. Trivy parses remote images; IgnoreDebt does not execute those images. Keep evidence directories immutable during review and restrict write access to the CI identity. Keep scanner logs and private reports out of public issues and pull requests. Review patches manually and verify them immediately before applying.

## Dependency response

Development and CI use `uv.lock` with frozen sync. Exported hash-pinned runtime/development requirements support isolated installation and audit. CI audits the exported full dependency set and fails on reported advisories or audit failure. The [dated audit](docs/audits/2026-12-11/README.md) records its scope and unassessed criteria. An audit is a point-in-time check, not a security guarantee.

## Candidate artifact signing

The manual candidate workflow uses GitHub Actions OIDC and GitHub attestations, with signing permissions confined to a separate job that never installs candidate packages. It pins the source SHA, workflow identity, and artifact transfer to the current run. Signature verification and a modified-copy negative check must pass before an artifact is labeled verified signed. Validate-only output is unsigned. See [release verification](docs/RELEASING.md) for identity constraints, service availability, and the independent verification procedure. Artifact signatures do not authenticate imported scan evidence or certify application security.
