"""Offline regression over an unmodified public linux/arm64 Trivy capture."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from ignoredebt.cli import app
from ignoredebt.inputs import load_json
from ignoredebt.parsers.trivy_json import parse_trivy_report
from ignoredebt.scanner import hash_file

ARM64 = Path(__file__).parents[1] / "fixtures/real-trivy-arm64"
CAPTURE = load_json(ARM64 / "capture.json")


def review(base: Path) -> tuple[int, dict[str, object]]:
    result = CliRunner().invoke(
        app,
        [
            "check",
            "--ignore",
            str(base / ".trivyignore.yaml"),
            "--manifest",
            str(base / "targets.yaml"),
            "--format",
            "json",
            "--now",
            CAPTURE["clock"],
        ],
    )
    return result.exit_code, json.loads(result.stdout)


def test_captured_arm64_finding_is_still_matched() -> None:
    evidence = load_json(ARM64 / "report.evidence.json")
    assert evidence["platform"] == CAPTURE["platform"] == "linux/arm64"
    assert evidence["image_digest"] == CAPTURE["image_digest"]
    assert hash_file(ARM64 / "report.json") == evidence["report_digest"] == CAPTURE["report_digest"]
    findings = parse_trivy_report(ARM64 / "report.json", "image")
    assert len({finding.vulnerability_id for finding in findings}) == CAPTURE["finding_count"]
    assert CAPTURE["selected_finding"] in {finding.vulnerability_id for finding in findings}
    code, data = review(ARM64)
    assert code == 0 and data["evaluation"] == "complete"
    assert data["decisions"][0]["verdict"] == "STILL_MATCHED"


def test_captured_arm64_report_tampering_blocks_review(tmp_path: Path) -> None:
    copy = tmp_path / "case"
    shutil.copytree(ARM64, copy)
    (copy / "report.json").write_bytes((copy / "report.json").read_bytes() + b"\n")
    code, data = review(copy)
    assert code == 2 and data["review_candidates"] == 0
    assert data["decisions"][0]["verdict"] == "INCOMPLETE"


def test_captured_arm64_platform_mismatch_blocks_review(tmp_path: Path) -> None:
    copy = tmp_path / "case"
    shutil.copytree(ARM64, copy)
    metadata = copy / "report.evidence.json"
    changed = load_json(metadata)
    changed["platform"] = "linux/amd64"
    metadata.write_text(json.dumps(changed))
    code, data = review(copy)
    assert code == 2 and data["review_candidates"] == 0
    assert data["decisions"][0]["verdict"] == "INCOMPLETE"
