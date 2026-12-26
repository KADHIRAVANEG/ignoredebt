"""Unresolved scope evidence points to a repairable target without exposing report contents."""

from __future__ import annotations

import hashlib
import html
import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from ignoredebt.cli import app

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures/still-matched"


def test_unresolved_scope_diagnostic_in_all_formats(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle"
    shutil.copytree(FIXTURE, bundle)
    (bundle / ".trivyignore.yaml").write_text(
        'vulnerabilities:\n  - id: DEMO-FINDING-A\n    purls: ["pkg:apk/alpine/demo-pkg"]\n'
    )
    report = bundle / "scans/worker.json"
    content = json.loads(report.read_text())
    malformed_purl = "pkg:apk/alpine/demo%zz\x1b[31mPRIVATE-REPORT-SENTINEL"
    content["Results"][0]["Vulnerabilities"][0]["PkgIdentifier"]["PURL"] = malformed_purl
    report.write_text(json.dumps(content))
    metadata = bundle / "scans/worker.evidence.json"
    evidence = json.loads(metadata.read_text())
    evidence["report_digest"] = "sha256:" + hashlib.sha256(report.read_bytes()).hexdigest()
    metadata.write_text(json.dumps(evidence))

    reason = (
        "worker-linux-amd64: unresolved PURL/path metadata in worker.json; "
        "next: review scope fields and regenerate this target's scan bundle"
    )
    for output_format in ("terminal", "json", "markdown", "sarif"):
        result = CliRunner().invoke(
            app,
            [
                "check",
                "--ignore",
                str(bundle / ".trivyignore.yaml"),
                "--manifest",
                str(bundle / "targets.yaml"),
                "--format",
                output_format,
                "--now",
                "2026-12-05T12:30:00Z",
            ],
        )
        assert result.exit_code == 2
        assert reason in html.unescape(result.stdout)
        assert malformed_purl not in result.stdout
        assert "PRIVATE-REPORT-SENTINEL" not in result.stdout
        assert "\x1b" not in result.stdout
        if output_format == "json":
            data = json.loads(result.stdout)
            assert data["schema_version"] == 2
            assert data["review_candidates"] == 0
            assert data["decisions"][0]["verdict"] == "INCOMPLETE"
            assert data["decisions"][0]["source"]["line"] == 2
            assert data["decisions"][0]["source"]["file"] == ".trivyignore.yaml"
        elif output_format == "sarif":
            data = json.loads(result.stdout)
            run = data["runs"][0]
            assert run["properties"]["reviewCandidates"] == 0
            assert run["results"][0]["ruleId"] == "ID003"
            assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 2
            assert (
                run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                == ".trivyignore.yaml"
            )
        elif output_format == "terminal":
            assert "Source    .trivyignore.yaml:2" in result.stdout
        else:
            assert "`.trivyignore.yaml:2`" in result.stdout

    # Changing the report after its evidence digest is recorded must suppress candidates.
    report.write_bytes(report.read_bytes() + b"\n")
    for output_format in ("terminal", "json", "markdown", "sarif"):
        result = CliRunner().invoke(
            app,
            [
                "check",
                "--ignore",
                str(bundle / ".trivyignore.yaml"),
                "--manifest",
                str(bundle / "targets.yaml"),
                "--format",
                output_format,
                "--now",
                "2026-12-05T12:30:00Z",
            ],
        )
        assert result.exit_code == 2
        assert "PRIVATE-REPORT-SENTINEL" not in result.stdout
        if output_format == "json":
            data = json.loads(result.stdout)
            assert data["evaluation"] == "incomplete"
            assert data["review_candidates"] == 0
            assert data["decisions"][0]["verdict"] == "INCOMPLETE"
        elif output_format == "sarif":
            data = json.loads(result.stdout)
            assert data["runs"][0]["properties"]["reviewCandidates"] == 0
        else:
            assert "report_digest does not match worker.json" in result.stdout
