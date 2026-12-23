# Synthetic Trivy scope oracle replay

This is an offline replay of synthetic reports. It did not scan images or authenticate production evidence.

- Local combined source commit: `745f0a152b7e9befe1cdb79fe792ffdf1df5f460`
- Source order: `develop` `ac73daf9eb437a197dd561b7643e14ebd5c4a6cb`, PR #1 `edcf8c75da8a0bec9cdb96d979497918a1670d6e`, PR #2 `e76b61d580192e0ac87b209db5d96a4c1bce3de8`, PR #3 `b97db7770b24da72eb0735c6219cf4fae158bbb0`, then oracle harness `7524065a3001de08f2443a4415ccff0666d1a017`
- Archive SHA-256: `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6`, the value pinned in `.github/workflows/live-trivy.yml`
- Binary version: Trivy 0.77.0
- Binary SHA-256: `ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37`
- Fixture SHA-256: `9ef1ccbb5afedb9d4e0d7a7d905d1e43d7cad19113d416ae58ff9dcd15e560fe`
- Command: `python scripts/verify_scope_oracle.py --trivy /absolute/path/to/trivy --timeout 40 --results oracle-results.jsonl`
- Outcome: 45 starts, 45 results, all pass. No timeout or discrepancy. Slowest case was `simple-class-negative` at 0.4 seconds.

The adjacent JSONL file records each case's expected and observed decision, elapsed time, and failure reason. A timeout leaves a recorded `start` and a `timeout` result and exits nonzero. The fixture is `tests/fixtures/scopes/trivy077-oracle.json` after PR #2 is integrated. The earlier unlabelled 20-second timeout could not be attributed to a case because the old verifier did not record progress. This successful replay does not retroactively identify that case.

This is source verification only. The independent real-project maintainer trial and signed candidate verification from the promoted commit remain pending.
