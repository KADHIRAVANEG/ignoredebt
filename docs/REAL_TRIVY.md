# Real Trivy validation — December 9–14, 2026

Two public Alpine images were scanned by the controlled IgnoreDebt producer. Images were inspected, never executed. Full raw JSON reports are committed under `tests/fixtures/real-trivy/`; no finding records were fabricated or removed.

## Exact inputs

- Trivy: **0.77.0**, Linux x86_64 binary from the upstream GitHub release.
- Release archive SHA-256: `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6`, matched against the published checksum file. This checks archive consistency; it is not independent signature verification.
- Platform: `linux/amd64`.
- Older image: `docker.io/library/alpine@sha256:02bb6f428431fbc2809c5d1b41eab5a68350194fb508869a33cb1af4444c9b11` (resolved from `alpine:3.18.0`).
- Newer image: `docker.io/library/alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f` (resolved from `alpine:3.22` during this run).
- Database schema: 2; updated `2026-12-09T01:22:29.458653649Z`.
- Database file SHA-256: `eff2b3060cad82e7d5574d7567c9eb7e7ad84b3071c736a2be91e2b20b71665f`.
- Downloaded GHCR database layer SHA-256: `607a165bb4e9722f7fc3ab02a99263950edc0be3e7bd8f92d615235e0b754905`, checked before extraction.

The default database transport was slow locally, so this run fetched the upstream GHCR OCI manifest/layer directly and verified the layer digest before extracting `trivy.db` and `metadata.json`. No database records were modified. The capture script then used that prepared cache with updates disabled and verified the database file stayed unchanged during each scan.

## Observed outcomes

| Review | Expected/observed result | Exit |
| --- | --- | --- |
| Both actual reports, ignore `CVE-2022-48174` | STILL_MATCHED in `old` only | 0 |
| Newer report only, same exception | UNMATCHED_IN_SCOPE | 1 |
| Missing older report | INCOMPLETE, zero review candidates | 2 |
| Tampered report bytes | INCOMPLETE, digest mismatch | 2 |
| Wrong platform | INCOMPLETE, platform mismatch | 2 |
| Filtered settings claim | INCOMPLETE, unsupported producer settings | 2 |
| Report image identity changed and rehashed | INCOMPLETE, identity mismatch | 2 |
| Review clock beyond allowed age | INCOMPLETE, stale evidence | 2 |

The older report contains **22 unique advisory IDs** and the newer report **14**. These are unique IDs, not severity-weighted risk scores, and they do not establish exploitability. The selected old-only finding is real scanner output. A current scan may produce different results as vulnerability data evolves.

The raw image metadata, package inventory, and per-finding references remain available in the committed reports. No database or scanner binary is included in the repository.

## Reproduce a fresh capture

Install/verify Trivy 0.77.0 from [upstream releases](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0), prepare its database, then run:

```sh
trivy --cache-dir /tmp/ignoredebt-cache image --download-db-only
uv run python scripts/capture_real_scans.py \
  --trivy /absolute/path/to/trivy \
  --cache-dir /tmp/ignoredebt-cache \
  --output-dir /tmp/ignoredebt-fresh-capture
```

The output directory must not exist. This downloads public image layers and performs real scans with fixed settings; it never runs the images. The script selects an advisory observed in the older report and absent from the newer report. If no such advisory exists, it stops rather than inventing one. A refreshed database can change the selected advisory and counts.

For an actual fresh review:

```sh
uv run ignoredebt check \
  --ignore /tmp/ignoredebt-fresh-capture/.trivyignore.yaml \
  --manifest /tmp/ignoredebt-fresh-capture/targets.yaml --format markdown
```

## Replay the stored regression evidence offline

The test suite freezes the review clock to `capture.json` so old fixtures remain useful without disabling operational freshness checks:

```sh
uv run pytest tests/integration/test_real_trivy.py
```

These nine offline tests do not rerun Trivy or refresh its database. The manual `live-trivy` workflow reruns public-image capture when explicitly dispatched. Avoid calling an offline replay a fresh scan.

The manual workflow also requests a separate Linux arm64 scan of pinned Alpine and a Linux amd64 scan of pinned public Nginx. It reviews each evidence bundle with an empty ignore file and uploads the raw bundles as short-lived workflow artifacts. The observed runs are recorded below; they do not establish a complete application release matrix.

## Additional arm64 execution — December 14, 2026

[Live workflow run 49332670750](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49332670750) passed on feature commit `06a71dfff78660101095b07b4f498fd01e73439a`. It used checksum-verified Trivy 0.77.0 and a fresh database, then scanned the pinned newer Alpine image for `linux/arm64`. The controlled producer created a bundle, and `check` accepted that bundle with an empty ignore file (exit 0). The downloaded raw report identified `linux/arm64` and the requested repository digest. Its SHA-256 was `b99a70589277fe86291e5a99f2ffbdd0707577716074ce8bff415208f6f50897`, matching stored evidence; the database file digest was `7f6115ba2997f213338e22ba445d7b6bb5e205c0035ab5c6ece230b8d8c28050`. The report contained 14 unique advisory IDs. The workflow artifact expires after seven days. This validates one public arm64 image, not an application-image matrix or an independent maintainer trial.

The complete downloaded arm64 report, producer evidence, and single-target manifest are also committed in `tests/fixtures/real-trivy-arm64/`. `capture.json` records the source run, commit, clock, hashes, image identity, finding count, and one advisory actually observed in the report. `tests/integration/test_real_trivy_arm64.py` replays the matched finding and rejects report tampering and platform mismatch. These are offline regressions using the captured clock; they do not repeat a live scan.

## Public Nginx image execution — December 14, 2026

[Live workflow run 49334015892](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49334015892) passed on feature commit `3fba7b1cc9b9d95a543981388f69df600b69884a`. It scanned `docker.io/library/nginx@sha256:c3f899dfd6a13c4ef53d4337cd87a0cef3f0cd8c908dd6f37ba72caefa06bfbe` for `linux/amd64` with the controlled Trivy 0.77.0 producer, then reviewed the bundle with an empty ignore file (exit 0). The downloaded report identified the requested repository digest and platform. The report SHA-256 was `8e34332e6fbb93f2916a12e6933c6b7cdf255d946cb62e6ed22ef60ea00d79f7`, matching the evidence file; the database file digest was `7f6115ba2997f213338e22ba445d7b6bb5e205c0035ab5c6ece230b8d8c28050`. The report contained 252 unique advisory IDs. The raw workflow artifact expires after seven days. This exercises a public application-server image, but is not an independent maintainer trial or a complete application release matrix.

## Trust limits

The producer controls process settings and checks report/manifest/metadata identity. Stored bundles remain unsigned and can be forged by someone who controls all inputs; this is not authenticated provenance. These runs exercised public Alpine on amd64/arm64 and public Nginx on amd64. They did not exercise private registries, a production application's complete release matrix, or production credentials.

Trivy's [filtering documentation](https://trivy.dev/docs/latest/configuration/filtering/) describes mechanisms that can remove findings. The controlled profile disables those filters within its documented configuration; it does not guarantee every package is discoverable or that every vulnerability is known.
