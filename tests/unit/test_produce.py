"""Unit tests for the ignoredebt produce command."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from ignoredebt.cli import app
from ignoredebt.evidence import validate_target_evidence
from ignoredebt.models import TargetSpec

runner = CliRunner()


def test_produce_generates_valid_evidence(tmp_path: Path) -> None:
    report = tmp_path / "web.json"
    report.write_text(json.dumps({"SchemaVersion": 2, "Results": []}), encoding="utf-8")
    out = tmp_path / "web.evidence.json"
    img_digest = "sha256:" + "1" * 64

    res = runner.invoke(
        app,
        [
            "produce",
            "--scanner-version",
            "trivy 0.58.0",
            "--db-digest",
            "sha256:" + "a" * 64,
            "--unfiltered",
            "--report",
            str(report),
            "--image-digest",
            img_digest,
            "--output",
            str(out),
        ],
    )
    assert res.exit_code == 0
    assert out.is_file()

    target = TargetSpec(name="web", image_digest=img_digest, report=report, metadata=out)
    assert validate_target_evidence(target, max_scan_age_hours=24) == []
