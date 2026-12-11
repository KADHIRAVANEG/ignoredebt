# Independent maintainer trial report — TEMPLATE

**Status: NOT STARTED.** Copy this template for an actual trial; do not mark this file as an executed trial.

## Identity and consent

- Trial date:
- Participant handle/name (with consent):
- Confirmation that participant maintains the tested project and did not implement IgnoreDebt:
- Project/reference (sanitized if necessary):
- Permission to share this report and listed evidence:
- Exact tested source commit SHA:
- Candidate workflow run/artifact ID, if used:
- Installation/signature verification method:
- Environment: OS, filesystem, architecture, Python, uv, Trivy version/checksum:
- Author assistance received and independent reruns after fixes:

## Expected matrix and provenance

- Independent source of the expected matrix:
- Expected image/component/platform entries:
- Actual manifest entries and comparison:
- Image digests, scanner/database context, scan timestamps:
- Ignore-file digest:
- Sanitized evidence location and retention owner:

## Observed results

For every case include the command, expected outcome, actual verdict/exit status, and evidence reference. Use NOT OBSERVED / NOT EXERCISED where applicable; never infer a pass.

| Case | Expected | Actual verdict / exit | Evidence | Pass / Fail / Not observed |
| --- | --- | --- | --- | --- |
| Independent installation and help | Works from documented instructions | | | |
| Matrix matches expected release coverage | Every expected entry represented | | | |
| Real still-matching exception | Matches every applicable target | | | |
| Real stale exception | Unmatched only with complete supported coverage | | | |
| Missing report, target retained | Incomplete, exit 2 | | | |
| Tampered report | Integrity failure, exit 2 | | | |
| Stale evidence | Incomplete, exit 2 | | | |
| Unsupported rule | No removal candidate | | | |
| Existing output marker | Refused; marker unchanged | | | |
| Review patch and original-byte preservation | Eligible blocks only; no input edits | | | |
| Source changed after patch generation | Verification rejects stale patch | | | |
| Optional expiry/ownership | Flags separate from matching | | | |
| Optional signed-artifact verification | Identity/SHA verified; changed artifact rejected | | | |

## Usability and findings

- Setup time and undocumented assumptions:
- Participant's explanation of complete/unmatched/incomplete and unsigned producer claims:
- Incorrect or confusing decisions:
- Unsupported workflows/scopes:
- Unsafe candidate suggestions (list observations; do not assume zero):
- Issue references, fixes, and exact rerun SHA/results:
- Would the participant use it in another release? Why?

## Gate decision

- Participant decision: PASS / FAIL / PARTIAL / NOT STARTED:
- Required cases still missing:
- Participant confirmation, date, and consented evidence reference:
- Repository maintainer review and unresolved release blockers:

PASS requires the mandatory cases in [the checklist](../MAINTAINER_TRIAL.md), independent operation, and no unresolved unsafe verdict on the tested SHA. A later relevant code change requires an affected-case rerun. This trial does not certify unsupported platforms, scanners, or production environments.
