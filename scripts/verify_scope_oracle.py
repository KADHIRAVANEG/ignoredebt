"""Recheck stored synthetic scope cases using the real Trivy 0.77.0 binary.

No scanner database, image downloads, or container execution is needed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any


def _record(output: Any, item: dict[str, Any]) -> None:
    line = json.dumps(item, sort_keys=True)
    print(line, flush=True)
    if output is not None:
        output.write(line + "\n")
        output.flush()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trivy", required=True)
    parser.add_argument("--case", help="Replay only the named fixture case")
    parser.add_argument("--results", type=Path, help="Write a per-case JSONL record")
    parser.add_argument("--timeout", type=int, default=40, help="Seconds per conversion (1–120)")
    args = parser.parse_args()
    if not 1 <= args.timeout <= 120:
        parser.error("--timeout must be between 1 and 120 seconds")
    executable = shutil.which(args.trivy)
    if executable is None:
        parser.error("Trivy binary not found")
    binary = str(Path(executable).resolve())
    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/scopes/trivy077-oracle.json"
    fixture_bytes = fixture.read_bytes()
    corpus = json.loads(fixture_bytes)
    if corpus.get("trivy_version") != "0.77.0":
        parser.error("Fixture requires Trivy 0.77.0")
    cases = corpus["cases"]
    if args.case is not None:
        cases = [case for case in cases if case["name"] == args.case]
        if len(cases) != 1:
            parser.error("--case must name exactly one fixture case")
    with tempfile.TemporaryDirectory(prefix="ignoredebt-oracle-") as directory:
        work = Path(directory)
        env = {"PATH": os.defpath, "HOME": directory}
        version = (
            subprocess.run(
                [binary, "--version"],
                capture_output=True,
                env=env,
                cwd=work,
                timeout=15,
                check=True,
            )
            .stdout.decode()
            .splitlines()[0]
        )
        if version != "Version: 0.77.0":
            parser.error("Requires Trivy 0.77.0")
        (work / "config.yaml").write_text("{}")
        output = args.results.open("w") if args.results is not None else None
        try:
            _record(
                output,
                {
                    "event": "header",
                    "trivy_version": version,
                    "trivy_sha256": hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
                    "fixture_sha256": hashlib.sha256(fixture_bytes).hexdigest(),
                    "timeout_seconds": args.timeout,
                },
            )
            failures = 0
            for case in cases:
                name = case["name"]
                _record(output, {"event": "start", "case": name})
                finding = case["finding"]
                vulnerability = {
                    "VulnerabilityID": finding["vulnerability_id"],
                    "PkgName": "foo",
                    "InstalledVersion": "1.2.3",
                    "Severity": "HIGH",
                    "PkgPath": finding["pkg_path"],
                }
                if finding["pkg_purl"] is not None:
                    vulnerability["PkgIdentifier"] = {"PURL": finding["pkg_purl"]}
                report = {
                    "SchemaVersion": 2,
                    "ArtifactName": "scope-oracle",
                    "Results": [
                        {
                            "Target": finding["artifact_target"],
                            "Class": "lang-pkgs",
                            "Type": "npm",
                            "Vulnerabilities": [vulnerability],
                        }
                    ],
                }
                (work / "report.json").write_text(json.dumps(report))
                (work / "ignore.yaml").write_text(json.dumps({"vulnerabilities": [case["rule"]]}))
                (work / "output.json").unlink(missing_ok=True)
                started = time.monotonic()
                command = [
                    binary,
                    "--config",
                    str(work / "config.yaml"),
                    "convert",
                    "--format",
                    "json",
                    "--ignorefile",
                    str(work / "ignore.yaml"),
                    "--output",
                    str(work / "output.json"),
                    str(work / "report.json"),
                ]
                observed: bool | None = None
                status = "error"
                reason = ""
                try:
                    subprocess.run(
                        command,
                        cwd=work,
                        env=env,
                        capture_output=True,
                        timeout=args.timeout,
                        check=True,
                    )
                    converted = json.loads((work / "output.json").read_text())
                    remaining = [
                        vuln
                        for result in converted.get("Results") or []
                        for vuln in result.get("Vulnerabilities") or []
                    ]
                    observed = not remaining
                    status = "pass" if observed == case["trivy_match"] else "mismatch"
                    if status == "mismatch":
                        reason = "Trivy decision differs from recorded outcome"
                except subprocess.TimeoutExpired:
                    status = "timeout"
                    reason = "Trivy convert exceeded per-case timeout"
                except (subprocess.CalledProcessError, OSError, ValueError, KeyError) as exc:
                    reason = type(exc).__name__
                elapsed = round(time.monotonic() - started, 3)
                if status != "pass":
                    failures += 1
                _record(
                    output,
                    {
                        "event": "result",
                        "case": name,
                        "status": status,
                        "elapsed_seconds": elapsed,
                        "expected_match": case["trivy_match"],
                        "observed_match": observed,
                        "reason": reason,
                    },
                )
            print(
                f"Verified {len(cases) - failures}/{len(cases)} cases. "
                f"VERDICT: {'PASS' if failures == 0 else 'FAIL'}",
                flush=True,
            )
            if failures:
                raise SystemExit(1)
        finally:
            if output is not None:
                output.close()


if __name__ == "__main__":
    main()
