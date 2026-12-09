"""Regression tests for false-unmatched results and unsafe producer claims."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ignoredebt.cli import app
from ignoredebt.evidence import EvidenceError, parse_evidence, validate_target_evidence
from ignoredebt.matcher import evaluate_rules
from ignoredebt.models import IgnoreRule, SourceLocation, TargetSpec, Verdict
from ignoredebt.parsers.ignore_yaml import IgnoreParseError, parse_ignore_file
from ignoredebt.parsers.manifest import ManifestError, parse_manifest
from ignoredebt.parsers.trivy_json import TrivyReportError, parse_trivy_report

FIXTURES = Path(__file__).parents[1] / "fixtures"
NOW = datetime(2026, 12, 5, 12, 30, tzinfo=UTC)


@pytest.mark.parametrize(
    "results",
    [
        [None],
        [{"Vulnerabilities": {}}],
        [{"Vulnerabilities": [None]}],
        [{"Vulnerabilities": [{"PkgName": "canary"}]}],
    ],
)
def test_malformed_findings_cannot_be_silently_dropped(tmp_path: Path, results: object) -> None:
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"SchemaVersion": 2, "Results": results}))
    with pytest.raises(TrivyReportError):
        parse_trivy_report(report, "web")


@pytest.mark.parametrize(
    "raw", ["{}", '{"SchemaVersion":2}', '{"SchemaVersion":2,"Results":[],"Results":[null]}']
)
def test_missing_and_duplicate_json_records_fail(tmp_path: Path, raw: str) -> None:
    report = tmp_path / "report.json"
    report.write_text(raw)
    with pytest.raises(TrivyReportError):
        parse_trivy_report(report, "web")


@pytest.mark.parametrize(
    "change", ["missing-filter", "future", "naive", "unknown-scanner", "bad-db"]
)
def test_untrustworthy_metadata_fails(tmp_path: Path, change: str) -> None:
    meta = json.loads((FIXTURES / "still-matched/scans/web.evidence.json").read_text())
    if change == "missing-filter":
        del meta["filtered_or_suppressed"]
    elif change == "future":
        meta["completed_at"] = "2099-01-01T00:00:00Z"
    elif change == "naive":
        meta["completed_at"] = "2026-12-05T12:00:00"
    elif change == "unknown-scanner":
        meta["scanner_version"] = "trivy 99.0.0"
    else:
        meta["db_digest"] = "sha256:" + "0" * 64
    metadata = tmp_path / "meta.json"
    metadata.write_text(json.dumps(meta))
    target = TargetSpec(
        "web", meta["image_digest"], FIXTURES / "still-matched/scans/web.json", metadata
    )
    assert validate_target_evidence(target, 24, NOW)


def test_no_targets_never_means_unmatched() -> None:
    rule = IgnoreRule("DEMO", SourceLocation("ignore.yaml", 1))
    result = evaluate_rules([rule], [])
    assert result.exit_code == 2
    assert result.decisions[0].verdict == Verdict.INCOMPLETE


def test_true_source_lines_and_unsupported_scope(tmp_path: Path) -> None:
    path = tmp_path / ".trivyignore.yaml"
    path.write_text("# comment\n\nvulnerabilities:\n  - id: DEMO\n    purls: []\n")
    rule = parse_ignore_file(path)[0]
    assert rule.location.line == 4
    assert not rule.is_supported


@pytest.mark.parametrize(
    "text",
    [
        "vulnerabilities: &a [*a]",
        "vulnerabilities: []\nvulnerabilities: []",
        "vulnerabilities: [" + "[" * 40 + "]" * 40 + "]",
    ],
)
def test_alias_duplicate_and_deep_yaml_rejected(tmp_path: Path, text: str) -> None:
    path = tmp_path / "ignore.yaml"
    path.write_text(text)
    with pytest.raises(IgnoreParseError):
        parse_ignore_file(path)


def test_manifest_rejects_unknown_fields_and_duplicate_paths(tmp_path: Path) -> None:
    shutil.copytree(FIXTURES / "unmatched", tmp_path / "case")
    path = tmp_path / "case/targets.yaml"
    original = path.read_text()
    path.write_text(original + "\nextra: true\n")
    with pytest.raises(ManifestError):
        parse_manifest(path)
    path.write_text(original.replace("scans/worker.json", "scans/web.json"))
    with pytest.raises(ManifestError, match="Duplicate report"):
        parse_manifest(path)


def test_produce_requires_explicit_claims_and_refuses_overwrite(tmp_path: Path) -> None:
    report = FIXTURES / "still-matched/scans/web.json"
    out = tmp_path / "evidence.json"
    args = [
        "produce",
        "--report",
        str(report),
        "--image-digest",
        "sha256:" + "1" * 64,
        "--scanner-version",
        "trivy 0.58.0",
        "--db-digest",
        "sha256:" + "a" * 64,
        "--output",
        str(out),
    ]
    runner = CliRunner()
    assert runner.invoke(app, args).exit_code == 2
    assert not out.exists()
    assert runner.invoke(app, [*args, "--unfiltered"]).exit_code == 0
    before = out.read_bytes()
    assert runner.invoke(app, [*args, "--unfiltered"]).exit_code == 2
    assert out.read_bytes() == before
    assert parse_evidence(out).scanner_version == "trivy 0.58.0"


def test_json_error_does_not_echo_canary(tmp_path: Path) -> None:
    path = tmp_path / "evidence.json"
    path.write_text('{"completed_at":"PRIVATE_CANARY"}')
    with pytest.raises(EvidenceError) as caught:
        parse_evidence(path)
    assert "PRIVATE_CANARY" not in str(caught.value)


def test_known_match_survives_partial_coverage() -> None:
    from ignoredebt.models import Finding, TargetCoverage

    result = evaluate_rules(
        [IgnoreRule("DEMO", SourceLocation("ignore.yaml", 1))],
        [
            TargetCoverage("worker", True, findings=(Finding("DEMO", "worker"),)),
            TargetCoverage("web", False, issues=("missing web scan",)),
        ],
    )
    assert result.decisions[0].verdict == Verdict.STILL_MATCHED
    assert result.exit_code == 2
    assert result.review_candidates == 0


def test_untrusted_presentation_text_is_escaped() -> None:
    from ignoredebt.models import TargetCoverage
    from ignoredebt.reports import render_markdown, render_terminal

    result = evaluate_rules(
        [IgnoreRule("<script>`|\x1b[31m", SourceLocation("ignore.yaml", 1))],
        [TargetCoverage("web", False, issues=("bad <img>\x1b",))],
    )
    markdown = render_markdown(result)
    assert "<script>" not in markdown and "<img>" not in markdown
    assert "&#96;" in markdown and "\\|" in markdown
    assert "\x1b" not in markdown and "\x1b" not in render_terminal(result)


def test_mixed_database_context_is_incomplete(tmp_path: Path) -> None:
    from ignoredebt.coverage import evaluate_coverage

    shutil.copytree(FIXTURES / "unmatched", tmp_path / "case")
    metadata = tmp_path / "case/scans/worker.evidence.json"
    data = json.loads(metadata.read_text())
    data["db_digest"] = "sha256:" + "b" * 64
    metadata.write_text(json.dumps(data))
    manifest = parse_manifest(tmp_path / "case/targets.yaml")
    coverage = evaluate_coverage(manifest, NOW)
    assert len(coverage) == 2
    assert all(not target.valid for target in coverage)


def test_large_report_rejected_before_json_parse(tmp_path: Path) -> None:
    from ignoredebt.inputs import InputError, read_bytes

    path = tmp_path / "large.json"
    path.write_bytes(b"x" * 20)
    with pytest.raises(InputError, match="size limit"):
        read_bytes(path, 10)
