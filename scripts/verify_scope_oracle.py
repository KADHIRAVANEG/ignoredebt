"""Recheck stored synthetic scope cases using the real Trivy 0.77.0 binary.

No scanner database, image downloads, or container execution is needed.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trivy", required=True)
    args = parser.parse_args()
    executable = shutil.which(args.trivy)
    if executable is None:
        parser.error("Trivy binary not found")
    binary = str(Path(executable).resolve())
    corpus = json.loads(
        (
            Path(__file__).resolve().parents[1] / "tests/fixtures/scopes/trivy077-oracle.json"
        ).read_text()
    )
    with tempfile.TemporaryDirectory(prefix="ignoredebt-oracle-") as directory:
        work = Path(directory)
        env = {"PATH": os.defpath, "HOME": directory}
        version = subprocess.run(
            [binary, "--version"], capture_output=True, env=env, cwd=work, timeout=15, check=True
        )
        if version.stdout.decode().splitlines()[0] != "Version: 0.77.0":
            parser.error("Requires Trivy 0.77.0")
        (work / "config.yaml").write_text("{}")
        for case in corpus["cases"]:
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
            subprocess.run(
                [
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
                ],
                cwd=work,
                env=env,
                capture_output=True,
                timeout=20,
                check=True,
            )
            output = json.loads((work / "output.json").read_text())
            remaining = [
                v
                for result in output.get("Results") or []
                for v in result.get("Vulnerabilities") or []
            ]
            if (not remaining) != case["trivy_match"]:
                raise SystemExit(f"Oracle outcome changed: {case['name']}")
    print(f"Verified {len(corpus['cases'])} stored outcomes against Trivy 0.77.0. VERDICT: PASS")


if __name__ == "__main__":
    main()
