# Internal trial checklist rehearsal — December 16, 2026

**Status: PARTIAL, author-operated. This is not the independent maintainer trial.** No outside participant, independently enumerated application release matrix, participant consent/confirmation, or real application exception was available. The [independent checklist](../MAINTAINER_TRIAL.md) and release gate remain open.

## Candidate and environment

The tested wheel was downloaded from [signed candidate run 49740017746](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49740017746), for source commit `4ba8a467e89ff88600cb2422906f19179f298601`, artifact `verified-signed-candidate-49740017746-1`. Its wheel SHA-256 was `5d16d0e5bb29085a12878388ccbac7438915627e32abb58d7954fbd5bf015ff3`. A separate download verified all four signed subjects, the source and signer commit, workflow identity, issuer, provenance predicate, hosted-runner policy, checksums, and rejection of a changed wheel, as recorded in [VERIFICATION.md](../VERIFICATION.md). The wheel was installed into a new Python 3.12.15 environment outside the checkout; `ignoredebt --help` succeeded there.

The local host was Linux x86_64, kernel `7.3.7-2-cachyos`, with a `tmpfs` trial directory and uv 0.13.1. The [live Trivy run 49740018009](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49740018009) used checksum-verified Trivy 0.77.0 and a dedicated database cache. This rehearsal downloaded its `public-image-trivy-evidence` artifact. Setup time was not measured. The public images and their two-entry matrix were selected by the project's own capture script, not an independent release configuration.

| Target | Immutable image digest | Platform | Scan time (UTC) | Report SHA-256 |
| --- | --- | --- | --- | --- |
| old | `sha256:02bb6f428431fbc2809c5d1b41eab5a68350194fb508869a33cb1af4444c9b11` | `linux/amd64` | `2026-12-16T07:02:21.268323Z` | `bb3cc1ad9564bc86cad51dea6fb1a8ddf19e5dd590d4e08e460e93c16bedf1af` |
| current | `sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f` | `linux/amd64` | `2026-12-16T07:02:24.552698Z` | `752f91cf8f69e0d9dbc5501c166fabbc481e45e10e00bb3c488168c83a422b17` |

Both producer records reported database digest `sha256:67f734782ff74ce9279c93ef3e65d550eb8b2b1f6afbc48c8e072d20d6ddf261`, successful unfiltered scans, and the same scanner profile. The ignore-file SHA-256 was `c3bde9d7fa9f91edf5a2229dd504704c275540990ff4b84d17c4043eb5df58f7`. The raw old/current reports contained 22/14 distinct advisory IDs. Direct inspection found `CVE-2022-48174` in the old report and absent from the current report.

## Observed checklist cases

The commands below used `/tmp/ignoredebt-trial-rehearsal-venv/bin/ignoredebt` from the clean signed-wheel installation and the freshly downloaded workflow artifact under `/tmp/ignoredebt-trial-rehearsal/`. All checks ran with the real clock; no `--now` override was supplied. Each mutation used a separate disposable copy under `/tmp/ignoredebt-trial-cases/`; original downloaded evidence was unchanged. Temporary paths and workflow artifacts are not permanent evidence storage.

| Case | Command or input change | Observed result |
| --- | --- | --- |
| Full declared matrix | `ignoredebt check --ignore .trivyignore.yaml --manifest targets.yaml --format json` | Exit 0, `complete`, `STILL_MATCHED` on `old`, zero review candidates. |
| Current-image-only scope | Same `check`, using `current/targets.yaml` | Exit 1, `complete`, `UNMATCHED_IN_SCOPE`, one review candidate. This is a public-image historical example, not an application exception. |
| Missing report | Delete copied `old/report.json`, retain target entry | Exit 2, `incomplete`, `INCOMPLETE`, zero review candidates. |
| Tampered report | Append one byte to copied `old/report.json` | Exit 2, `incomplete`, `INCOMPLETE`, zero review candidates. |
| Stale evidence | Set copied old producer `completed_at` to `2020-01-01T00:00:00+00:00` | Exit 2, `incomplete`, `INCOMPLETE`, zero review candidates. This is a controlled timestamp mutation, not naturally aged evidence. |
| Unsupported rule | Add copied `paths: ["foo/[ab]"]` to the rule | Exit 2, `incomplete`, `UNSUPPORTED`, zero review candidates. |
| Expiry and ownership | Set expiry and ownership review date to December 15, 2026 on a copied still-matching rule | Exit 1, `complete`, `STILL_MATCHED`, flags `EXPIRED_EXCEPTION` and `OVERDUE_REVIEW`; no removal candidate. |
| Existing output | `ignoredebt suggest` with an existing `review-bundle/marker` | Exit 2; marker remained unchanged and no new files appeared. |
| Review patch | `ignoredebt suggest` with the current-only manifest and exact ignore-file digest, then `verify-patch` | Suggest exit 1, verify exit 0. The patch removed only the `CVE-2022-48174` block, retained `vulnerabilities:`, and did not edit the original input. No patch was applied. |
| Stale patch source | Append a newline to a copied ignore file after patch generation, then `verify-patch` | Exit 2; stale source rejected. |
| Signed artifact | Independent verification of candidate run 49740017746 | Four subjects passed; a one-byte wheel mutation was rejected (exit 1). |

For the copy checks, the exact command shape was:

```sh
ignoredebt check --ignore CASE/.trivyignore.yaml --manifest CASE/targets.yaml --format json
ignoredebt suggest --ignore CASE/.trivyignore.yaml --manifest CASE/current/targets.yaml \
  --expected-digest sha256:IGNORE_FILE_SHA256 --output-dir CASE/review-bundle
ignoredebt verify-patch --ignore CASE/.trivyignore.yaml --bundle CASE/review-bundle
```

`CASE` was replaced with each absolute disposable directory, and `IGNORE_FILE_SHA256` with the digest of that copied source. The generated patch was read directly before making the observation above. No input or repository security exception was removed.

## Gate decision and limitations

**PARTIAL.** The author-operated rehearsal found no unsafe candidate in the cases exercised. It cannot establish usability by another maintainer, independent matrix completeness, correct behavior on a real application release, private registry support, or participant understanding and consent. The public-image current-only result is a review candidate within declared scan coverage; it is not proof of remediation. Producer settings and image identity stored in the bundle remain unsigned claims even when the distribution wheel is signed. The independent maintainer trial must still be run and reported separately on an approved final candidate SHA.
