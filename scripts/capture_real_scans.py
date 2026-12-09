"""Capture real public-image regression bundles. Requires Trivy 0.77.0 and its DB.

Run from the checkout: uv run python scripts/capture_real_scans.py --help
No image is executed. Existing output is never overwritten.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from ignoredebt.inputs import load_json
from ignoredebt.scanner import LIVE_SCANNER_VERSION, scan_image

IMAGES = {
    "old": "docker.io/library/alpine@"
    "sha256:02bb6f428431fbc2809c5d1b41eab5a68350194fb508869a33cb1af4444c9b11",
    "current": "docker.io/library/alpine@"
    "sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f",
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trivy", default="trivy")
    parser.add_argument("--cache-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    output: Path = args.output_dir
    if output.exists():
        parser.error("output directory must not exist")
    for name, image in IMAGES.items():
        print(f"Scanning {name}: {image}", flush=True)
        scan_image(image, output / name, args.cache_dir, args.trivy, "linux/amd64")

    # Select an actual observed finding absent from the other actual report.
    def identifiers(name: str) -> set[str]:
        data = load_json(output / name / "report.json")
        return {
            v["VulnerabilityID"]
            for r in data.get("Results") or []
            for v in r.get("Vulnerabilities") or []
        }

    old = identifiers("old")
    current = identifiers("current")
    distinct = sorted(old - current)
    if not distinct:
        raise SystemExit("No old-only finding observed; keep reports, revise scenario explicitly")
    selected = distinct[0]
    (output / ".trivyignore.yaml").write_text(f"vulnerabilities:\n  - id: {selected}\n")
    combined = {"schema_version": 1, "policy": {"max_scan_age_hours": 24}, "targets": []}
    for name in IMAGES:
        target = load_json(output / name / "targets.yaml")["targets"][0]
        target.update(
            name=name, report=f"{name}/report.json", metadata=f"{name}/report.evidence.json"
        )
        combined["targets"].append(target)
    (output / "targets.yaml").write_text(json.dumps(combined, indent=2) + "\n")
    (output / "capture.json").write_text(
        json.dumps(
            {
                "scanner_version": LIVE_SCANNER_VERSION,
                "platform": "linux/amd64",
                "images": IMAGES,
                "selected_finding": selected,
                "old_findings": len(old),
                "current_findings": len(current),
                "clock": load_json(output / "old/report.evidence.json")["completed_at"],
                "note": "Full raw scanner reports. No finding records are fabricated or removed.",
            },
            indent=2,
        )
        + "\n"
    )
    print(f"Captured old-only finding {selected}; bundle: {output}", flush=True)


if __name__ == "__main__":
    main()
