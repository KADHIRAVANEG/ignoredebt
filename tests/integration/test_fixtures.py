"""Integration tests against the four core synthetic fixtures."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from ignoredebt.cli import app

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
FIXED_NOW = "2026-12-05T12:30:00Z"
runner = CliRunner()


def _run_fixture(name: str, fmt: str = "json") -> tuple[int, str]:
    base = FIXTURES / name
    res = runner.invoke(
        app,
        [
            "check",
            "--ignore",
            str(base / ".trivyignore.yaml"),
            "--manifest",
            str(base / "targets.yaml"),
            "--format",
            fmt,
            "--now",
            FIXED_NOW,
        ],
    )
    return res.exit_code, res.stdout


def test_still_matched_fixture() -> None:
    code, out = _run_fixture("still-matched")
    assert code == 0
    data = json.loads(out)
    assert data["evaluation"] == "complete"
    assert data["review_candidates"] == 0
    assert data["decisions"][0]["verdict"] == "STILL_MATCHED"
    assert data["decisions"][0]["matched_targets"] == ["worker-linux-amd64"]


def test_unmatched_fixture() -> None:
    code, out = _run_fixture("unmatched")
    assert code == 1
    data = json.loads(out)
    assert data["evaluation"] == "complete"
    assert data["review_candidates"] == 1
    assert data["decisions"][0]["verdict"] == "UNMATCHED_IN_SCOPE"


def test_incomplete_fixture() -> None:
    code, out = _run_fixture("incomplete")
    assert code == 2
    data = json.loads(out)
    assert data["evaluation"] == "incomplete"
    assert data["review_candidates"] == 0
    assert data["decisions"][0]["verdict"] == "INCOMPLETE"
    issues = data["targets"]["coverage_issues"]
    assert any(
        "worker-linux-amd64" in issue and "worker.json" in issue and "next:" in issue
        for issue in issues
    )


def test_unsupported_fixture() -> None:
    code, out = _run_fixture("unsupported")
    assert code == 2
    data = json.loads(out)
    assert data["evaluation"] == "incomplete"
    assert data["review_candidates"] == 0
    assert data["decisions"][0]["verdict"] == "UNSUPPORTED"


def test_terminal_and_markdown_formats() -> None:
    code_term, out_term = _run_fixture("still-matched", fmt="terminal")
    assert code_term == 0
    assert "DEMO-FINDING-A" in out_term
    assert "STILL_MATCHED" in out_term
    assert "Coverage    2/2 targets verified" in out_term
    assert "Action      No review candidates" in out_term

    code_md, out_md = _run_fixture("unmatched", fmt="markdown")
    assert code_md == 1
    assert "## IgnoreDebt Review" in out_md
    assert "UNMATCHED_IN_SCOPE" in out_md

    code_incomplete, out_incomplete = _run_fixture("incomplete", fmt="terminal")
    assert code_incomplete == 2
    assert "Action      Blocked until coverage is complete" in out_incomplete
    assert "Coverage to repair" in out_incomplete
    assert "next: regenerate" in out_incomplete


def test_json_preflight_error() -> None:
    res = runner.invoke(
        app, ["check", "--ignore", "missing", "--manifest", "missing", "--format", "json"]
    )
    assert res.exit_code == 2
    assert json.loads(res.stdout) == {
        "error_schema_version": 1,
        "code": "invalid_ignore",
        "exit_code": 2,
    }


def test_sarif_review_and_incomplete_evidence() -> None:
    matched_code, matched_out = _run_fixture("still-matched", "sarif")
    unmatched_code, unmatched_out = _run_fixture("unmatched", "sarif")
    incomplete_code, incomplete_out = _run_fixture("incomplete", "sarif")
    unsupported_code, unsupported_out = _run_fixture("unsupported", "sarif")
    assert (matched_code, unmatched_code, incomplete_code, unsupported_code) == (0, 1, 2, 2)

    matched = json.loads(matched_out)
    unmatched = json.loads(unmatched_out)
    incomplete = json.loads(incomplete_out)
    unsupported = json.loads(unsupported_out)
    assert matched["version"] == "2.1.0"
    assert matched["runs"][0]["results"] == []
    review = unmatched["runs"][0]["results"]
    assert len(review) == 1
    assert review[0]["ruleId"] == "ID001"
    assert review[0]["properties"]["findingType"] == "review_debt"
    assert review[0]["locations"][0]["physicalLocation"]["region"]["startLine"] > 0
    for report in (incomplete, unsupported):
        run = report["runs"][0]
        assert run["properties"]["reviewCandidates"] == 0
        assert run["invocations"][0]["executionSuccessful"] is False
        assert all(item["ruleId"] != "ID001" for item in run["results"])
        assert run["invocations"][0]["toolExecutionNotifications"]
    assert any(
        "next:" in item["message"]["text"]
        for item in incomplete["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    )


def test_sarif_preflight_error() -> None:
    result = runner.invoke(
        app, ["check", "--ignore", "missing", "--manifest", "missing", "--format", "sarif"]
    )
    assert result.exit_code == 2
    run = json.loads(result.stdout)["runs"][0]
    assert run["results"] == []
    assert run["properties"]["errorCode"] == "invalid_ignore"
    assert run["invocations"][0]["executionSuccessful"] is False


def test_sarif_lifecycle_finding() -> None:
    from datetime import UTC, datetime

    from ignoredebt.models import (
        EvaluationResult,
        ExceptionReview,
        IgnoreRule,
        RuleDecision,
        SourceLocation,
        Verdict,
    )
    from ignoredebt.reports.sarif import render_sarif

    decision = RuleDecision(
        rule=IgnoreRule("CVE-1234", SourceLocation(".trivyignore.yaml", 3)),
        verdict=Verdict.STILL_MATCHED,
        exception=ExceptionReview("rule-key", "expired", "assigned", "overdue", flags=("expired",)),
    )
    report = EvaluationResult((decision,), evaluated_at=datetime.now(UTC).isoformat())
    run = json.loads(render_sarif(report))["runs"][0]
    assert run["results"][0]["ruleId"] == "ID002"
    assert (
        run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == ".trivyignore.yaml"
    )
    assert run["invocations"][0]["executionSuccessful"] is True


def test_json_preflight_error_codes(tmp_path: Path) -> None:
    base = FIXTURES / "still-matched"
    invalid_manifest = tmp_path / "targets.yaml"
    invalid_manifest.write_text("schema_version: 99\n")
    invalid_exceptions = tmp_path / "exceptions.yaml"
    invalid_exceptions.write_text("schema_version: 99\nexceptions: []\n")
    cases = [
        (["--now", "not-a-date"], "invalid_clock"),
        (["--manifest", str(invalid_manifest)], "invalid_manifest"),
        (["--exceptions", str(invalid_exceptions)], "invalid_exceptions"),
    ]
    for extra, code in cases:
        result = runner.invoke(
            app,
            [
                "check",
                "--ignore",
                str(base / ".trivyignore.yaml"),
                "--manifest",
                str(base / "targets.yaml"),
                "--format",
                "json",
                *extra,
            ],
        )
        assert result.exit_code == 2
        assert json.loads(result.stdout) == {
            "error_schema_version": 1,
            "code": code,
            "exit_code": 2,
        }


def test_build_expected_matrix(tmp_path: Path) -> None:
    import shutil

    real = FIXTURES / "real-trivy"
    for name in ("old", "current"):
        shutil.copytree(real / name, tmp_path / name)
    output = tmp_path / "targets.yaml"
    assert runner.invoke(app, ["build-manifest", "--output", str(output)]).exit_code == 2
    assert not output.exists()
    args = ["build-manifest", "--output", str(output), "--expect", "old=linux/amd64", "--expect"]
    for invalid in ("old=linux/amd64", "current=linux/arm64", "missing=linux/amd64"):
        assert runner.invoke(app, [*args, invalid]).exit_code == 2
        assert not output.exists()
    old_digest = json.loads((real / "old" / "targets.yaml").read_bytes())["targets"][0][
        "image_digest"
    ]
    assert runner.invoke(app, [*args, f"current=linux/amd64@{old_digest}"]).exit_code == 2
    assert not output.exists()
    current_digest = json.loads((real / "current" / "targets.yaml").read_bytes())["targets"][0][
        "image_digest"
    ]
    assert runner.invoke(app, [*args, f"current=linux/amd64@{current_digest}"]).exit_code == 0
    assert json.loads(output.read_bytes()) == json.loads((real / "targets.yaml").read_bytes())
    assert runner.invoke(app, [*args, "current=linux/amd64"]).exit_code == 2
