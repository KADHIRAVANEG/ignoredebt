"""Offline regressions over full reports captured from real public-image scans."""

from __future__ import annotations

import json
import shutil
from datetime import datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ignoredebt.cli import app
from ignoredebt.inputs import load_json
from ignoredebt.parsers.trivy_json import parse_trivy_report
from ignoredebt.scanner import hash_file

REAL = Path(__file__).parents[1] / "fixtures/real-trivy"
CAPTURE = load_json(REAL / "capture.json")


def check(base: Path, manifest: Path | None = None) -> tuple[int, dict[str, object]]:
    result = CliRunner().invoke(
        app,
        [
            "check",
            "--ignore",
            str(base / ".trivyignore.yaml"),
            "--manifest",
            str(manifest or base / "targets.yaml"),
            "--format",
            "json",
            "--now",
            CAPTURE["clock"],
        ],
    )
    return result.exit_code, json.loads(result.stdout)


def test_actual_reports_are_bound_to_stored_evidence() -> None:
    for name in ["old", "current"]:
        evidence = load_json(REAL / name / "report.evidence.json")
        assert hash_file(REAL / name / "report.json") == evidence["report_digest"]
        findings = parse_trivy_report(REAL / name / "report.json", name)
        assert len({f.vulnerability_id for f in findings}) == CAPTURE[f"{name}_findings"]
        assert evidence["scanner_version"] == "trivy 0.77.0"


def test_real_matrix_retains_exception_for_old_image() -> None:
    code, data = check(REAL)
    assert code == 0 and data["evaluation"] == "complete"
    decision = data["decisions"][0]
    assert decision["id"] == CAPTURE["selected_finding"]
    assert decision["verdict"] == "STILL_MATCHED"
    assert decision["matched_targets"] == ["old"]


def test_real_newer_image_has_no_selected_match() -> None:
    code, data = check(REAL, REAL / "current/targets.yaml")
    assert code == 1
    assert data["review_candidates"] == 1
    assert data["decisions"][0]["verdict"] == "UNMATCHED_IN_SCOPE"


@pytest.mark.parametrize(
    "change", ["missing-report", "tampered-report", "platform", "filter-settings", "image-identity"]
)
def test_real_evidence_negative_cases(tmp_path: Path, change: str) -> None:
    base = tmp_path / "case"
    shutil.copytree(REAL, base)
    report = base / "old/report.json"
    metadata = base / "old/report.evidence.json"
    if change == "missing-report":
        report.unlink()
    elif change == "tampered-report":
        report.write_bytes(report.read_bytes() + b"\n")
    elif change == "platform":
        data = load_json(metadata)
        data["platform"] = "linux/arm64"
        metadata.write_text(json.dumps(data))
    elif change == "filter-settings":
        data = load_json(metadata)
        data["scan_settings"]["all_severities"] = False
        metadata.write_text(json.dumps(data))
    else:
        data = load_json(report)
        data["Metadata"]["RepoDigests"] = ["alpine@sha256:" + "f" * 64]
        report.write_text(json.dumps(data))
        data = load_json(metadata)
        data["report_digest"] = hash_file(report)
        metadata.write_text(json.dumps(data))
    code, data = check(base)
    assert code == 2 and data["review_candidates"] == 0
    assert data["decisions"][0]["verdict"] == "INCOMPLETE"


def test_real_reports_expire_with_actual_review_clock() -> None:
    from datetime import timedelta

    now = datetime.fromisoformat(CAPTURE["clock"]) + timedelta(days=2)
    result = CliRunner().invoke(
        app,
        [
            "check",
            "--ignore",
            str(REAL / ".trivyignore.yaml"),
            "--manifest",
            str(REAL / "targets.yaml"),
            "--format",
            "json",
            "--now",
            now.isoformat(),
        ],
    )
    assert result.exit_code == 2
    assert json.loads(result.stdout)["review_candidates"] == 0


def test_scoped_rules_match_real_package_identity_and_target(tmp_path: Path) -> None:
    from ignoredebt.coverage import evaluate_coverage
    from ignoredebt.matcher import evaluate_rules
    from ignoredebt.parsers.ignore_yaml import parse_ignore_file
    from ignoredebt.parsers.manifest import parse_manifest

    report = load_json(REAL / "old/report.json")
    row = next(
        r
        for r in report["Results"]
        if any(
            v["VulnerabilityID"] == CAPTURE["selected_finding"]
            for v in r.get("Vulnerabilities") or []
        )
    )
    vuln = next(
        v for v in row["Vulnerabilities"] if v["VulnerabilityID"] == CAPTURE["selected_finding"]
    )
    purl = vuln["PkgIdentifier"]["PURL"]
    path = tmp_path / "ignore.yaml"
    path.write_text(
        json.dumps(
            {
                "vulnerabilities": [
                    {"id": CAPTURE["selected_finding"], "purls": [purl], "paths": [row["Target"]]},
                    {"id": CAPTURE["selected_finding"], "purls": [purl], "paths": ["elsewhere/**"]},
                ]
            }
        )
    )
    result = evaluate_rules(
        parse_ignore_file(path),
        evaluate_coverage(
            parse_manifest(REAL / "targets.yaml"), datetime.fromisoformat(CAPTURE["clock"])
        ),
    )
    assert [d.verdict.value for d in result.decisions] == ["STILL_MATCHED", "UNMATCHED_IN_SCOPE"]
    assert result.is_complete and result.review_candidates == 1
