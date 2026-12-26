"""Measure bounded synthetic reviews with the installed IgnoreDebt CLI on Linux."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from statistics import median
from typing import Any

CASES = (("small", 100, 300), ("medium", 300, 1500), ("large", 600, 3000))
NOW = "2026-12-05T12:30:00Z"
IMAGE = "sha256:" + "1" * 64
DATABASE = "sha256:" + "2" * 64


def write_bundle(root: Path, rules: int, findings: int, seed: int) -> dict[str, int]:
    """Write deterministic fictitious report, rule, evidence, and manifest files."""
    if not 1 <= rules <= 600 or not 1 <= findings <= 3000:
        raise ValueError("Synthetic workload exceeds benchmark limits")
    root.mkdir(parents=True, exist_ok=True)
    matched = min(rules // 4, findings)
    advisory_ids = [f"BENCH-{i:06d}" for i in range(matched)]
    advisory_ids.extend(f"NOISE-{i:06d}" for i in range(findings - matched))
    random.Random(seed).shuffle(advisory_ids)
    rules_data = {
        "vulnerabilities": [
            {
                "id": f"BENCH-{i:06d}",
                "purls": ["pkg:apk/alpine/benchpkg"],
                "paths": ["**/package.json"],
            }
            for i in range(rules)
        ]
    }
    report_data = {
        "SchemaVersion": 2,
        "ArtifactName": "synthetic-image",
        "Metadata": {
            "RepoDigests": [f"example.invalid/synthetic@{IMAGE}"],
            "ImageConfig": {"os": "linux", "architecture": "amd64"},
        },
        "Results": [
            {
                "Target": "app/package.json",
                "Class": "lang-pkgs",
                "Type": "npm",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": advisory,
                        "PkgName": "benchpkg",
                        "PkgIdentifier": {"PURL": "pkg:apk/alpine/benchpkg@1.0.0"},
                        "PkgPath": "deps/package.json",
                    }
                    for advisory in advisory_ids
                ],
            }
        ],
    }
    ignore = json.dumps(rules_data, separators=(",", ":")).encode()
    report = json.dumps(report_data, separators=(",", ":")).encode()
    (root / ".trivyignore.yaml").write_bytes(ignore)
    (root / "report.json").write_bytes(report)
    metadata = {
        "image_digest": IMAGE,
        "platform": "linux/amd64",
        "report_digest": "sha256:" + hashlib.sha256(report).hexdigest(),
        "completed_at": "2026-12-05T12:00:00Z",
        "status": "success",
        "scanner_version": "trivy 0.77.0",
        "report_format": "json",
        "db_digest": DATABASE,
        "filtered_or_suppressed": False,
        "producer_profile": "trivy-image-unfiltered-v1",
        "scan_settings": {
            "scanners": ["vuln"],
            "all_severities": True,
            "ignore_unfixed": False,
            "ignore_status": [],
            "ignorefile": "empty",
            "ignore_policy": "disabled",
            "vex": [],
            "skip_files": [],
            "skip_dirs": [],
            "config": "empty",
            "environment": "isolated",
            "offline_scan": True,
        },
    }
    (root / "report.evidence.json").write_text(json.dumps(metadata, separators=(",", ":")))
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "policy": {"max_scan_age_hours": 24},
        "targets": [
            {
                "name": "synthetic-linux-amd64",
                "image_digest": IMAGE,
                "platform": "linux/amd64",
                "report": "report.json",
                "metadata": "report.evidence.json",
            }
        ],
    }
    (root / "targets.yaml").write_text(json.dumps(manifest, separators=(",", ":")))
    manifest["targets"][0]["report"] = "missing-report.json"
    (root / "targets-missing.yaml").write_text(json.dumps(manifest, separators=(",", ":")))
    return {
        "rules": rules,
        "findings": findings,
        "matched_rules": matched,
        "expected_candidates": rules - matched,
        "rule_bytes": len(ignore),
        "report_bytes": len(report),
    }


def run_review(executable: str, root: Path, *, missing: bool, timeout: int) -> dict[str, Any]:
    """Measure one CLI child and enforce its expected complete or incomplete verdict."""
    command = [
        executable,
        "check",
        "--ignore",
        str(root / ".trivyignore.yaml"),
        "--manifest",
        str(root / ("targets-missing.yaml" if missing else "targets.yaml")),
        "--format",
        "json",
        "--now",
        NOW,
    ]
    with tempfile.TemporaryFile(mode="w+") as output, tempfile.TemporaryFile(mode="w+") as errors:
        started = time.perf_counter()
        process = subprocess.Popen(command, stdout=output, stderr=errors)
        while True:
            pid, status, usage = os.wait4(process.pid, os.WNOHANG)
            if pid:
                break
            if time.perf_counter() - started > timeout:
                process.kill()
                os.wait4(process.pid, 0)
                process.returncode = -9
                raise subprocess.TimeoutExpired(command, timeout)
            time.sleep(0.01)
        elapsed = time.perf_counter() - started
        process.returncode = os.waitstatus_to_exitcode(status)
        output.seek(0)
        try:
            report = json.load(output)
        except json.JSONDecodeError as exc:
            raise RuntimeError("CLI did not return a JSON review") from exc
    if missing:
        if (
            process.returncode != 2
            or report.get("evaluation") != "incomplete"
            or report.get("review_candidates") != 0
            or not report.get("targets", {}).get("coverage_issues")
        ):
            raise RuntimeError("Missing evidence produced an unsafe or unexpected result")
    elif (
        process.returncode != 1
        or report.get("evaluation") != "complete"
        or report.get("targets", {}).get("valid") != 1
    ):
        raise RuntimeError("Complete review returned an unexpected verdict")
    return {
        "elapsed_seconds": round(elapsed, 4),
        "peak_kib": usage.ru_maxrss,
        "exit_code": process.returncode,
        "review_candidates": report["review_candidates"],
        "evaluation": report["evaluation"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ignoredebt", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--seed", type=int, default=48174)
    args = parser.parse_args()
    if not 1 <= args.repeats <= 5 or not 5 <= args.timeout <= 120:
        parser.error("repeats must be 1-5 and timeout 5-120 seconds")
    executable = shutil.which(args.ignoredebt)
    if executable is None or platform.system() != "Linux":
        parser.error("Requires an installed CLI on Linux")
    source = subprocess.run(
        ["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    cases = []
    with tempfile.TemporaryDirectory(prefix="ignoredebt-benchmark-") as directory:
        for name, rules, findings in CASES:
            root = Path(directory) / name
            generated = write_bundle(root, rules, findings, args.seed)
            runs = []
            for _ in range(args.repeats):
                run = run_review(executable, root, missing=False, timeout=args.timeout)
                if run["review_candidates"] != generated["expected_candidates"]:
                    raise RuntimeError("Synthetic candidate count changed")
                runs.append(run)
            cases.append(
                {
                    "name": name,
                    **generated,
                    "runs": runs,
                    "median_seconds": median(run["elapsed_seconds"] for run in runs),
                    "max_peak_kib": max(run["peak_kib"] for run in runs),
                }
            )
        missing = run_review(executable, root, missing=True, timeout=args.timeout)
    result = {
        "schema_version": 1,
        "source_commit": source,
        "seed": args.seed,
        "repeats": args.repeats,
        "timeout_seconds": args.timeout,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count_reported": os.cpu_count(),
        "cases": cases,
        "large_missing_evidence": missing,
    }
    with args.output.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(f"Verified {len(cases)} synthetic workloads and missing evidence: {args.output}")


if __name__ == "__main__":
    main()
