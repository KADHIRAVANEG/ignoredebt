"""Stable human and machine output from a fixed-clock synthetic review."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from ignoredebt.cli import app


@pytest.mark.parametrize("fmt", ["terminal", "json", "markdown"])
def test_stable_output(fmt: str) -> None:
    root = Path(__file__).parents[1]
    case = root / "fixtures/still-matched"
    result = CliRunner().invoke(
        app,
        [
            "check",
            "--ignore",
            str(case / ".trivyignore.yaml"),
            "--manifest",
            str(case / "targets.yaml"),
            "--now",
            "2026-12-05T12:30:00Z",
            "--format",
            fmt,
        ],
    )
    assert result.exit_code == 0
    assert result.stdout == (root / f"golden/still-matched.{fmt}.txt").read_text()


@pytest.mark.parametrize("fmt", ["terminal", "json", "markdown"])
def test_lifecycle_stable_output(fmt: str) -> None:
    root = Path(__file__).parents[2]
    result = CliRunner().invoke(
        app,
        [
            "check",
            "--ignore",
            str(root / "examples/exception-review/ignore.yaml"),
            "--manifest",
            str(root / "tests/fixtures/still-matched/targets.yaml"),
            "--exceptions",
            str(root / "examples/exception-review/exceptions.yaml"),
            "--now",
            "2026-12-05T12:30:00Z",
            "--format",
            fmt,
        ],
    )
    assert result.exit_code == 1
    assert result.stdout == (root / f"tests/golden/lifecycle.{fmt}.txt").read_text()
