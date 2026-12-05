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

    code_md, out_md = _run_fixture("unmatched", fmt="markdown")
    assert code_md == 1
    assert "## IgnoreDebt Review" in out_md
    assert "UNMATCHED_IN_SCOPE" in out_md
