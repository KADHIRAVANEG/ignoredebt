# W08 synthetic review benchmark

Reproducible internal benchmark for issue #11, using fictitious advisory IDs and files only. This exercises the installed IgnoreDebt CLI, not a live scanner or a real project. Source: `ac73daf9eb437a197dd561b7643e14ebd5c4a6cb` (`develop`).

Run with Python 3.12.16 on Linux-6.18.64-x86_64-with-glibc2.41 (9 reported CPUs), seed 48174, 3 repeats per complete workload, and a 30-second per-run limit:

```sh
uv sync --frozen --extra dev
uv run --frozen python scripts/benchmark_review.py --ignoredebt .venv/bin/ignoredebt --output benchmark-results.json --repeats 3 --timeout 30 --seed 48174
```

| Workload | Rules | Findings | Median elapsed seconds | Maximum child peak KiB | Review candidates |
| --- | ---: | ---: | ---: | ---: | ---: |
| small | 100 | 300 | 0.9462 | 30,980 | 75 |
| medium | 300 | 1500 | 1.1228 | 32,900 | 225 |
| large | 600 | 3000 | 1.5776 | 35,036 | 450 |

Every complete run returned exit 1 and the expected review candidate count. The large missing-report run took 1.0953 seconds with 34,628 KiB child peak; it returned exit 2, `incomplete`, and zero review candidates. Full individual measurements and input sizes are in [w08-benchmark-results.json](w08-benchmark-results.json).

The harness generates one synthetic target and a deterministic report and policy file at each size. It measures wall time and Linux `wait4` maximum child resident set size. These observations are machine-specific, include CLI startup, and do not predict scanner cost or real release-matrix behavior. The independent maintainer trial remains pending.
