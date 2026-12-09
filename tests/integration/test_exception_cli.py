"""CLI ownership/lifecycle reporting, exit precedence, and fixed-clock evidence."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ignoredebt.exceptions import rule_key
from ignoredebt.models import IgnoreRule, SourceLocation

ROOT = Path(__file__).parents[1]
FIXTURES = ROOT / "fixtures"
runner = CliRunner()


def invoke(
    tmp_path: Path,
    *,
    fmt: str = "json",
    expired: bool = False,
    entries: list[dict[str, object]] | None = None,
    fixture: str = "still-matched",
):
    ignore = tmp_path / "ignore.yaml"
    ignore.write_text(
        "vulnerabilities:\n  - id: DEMO-FINDING-A\n"
        + ("    expired_at: 2026-12-05\n" if expired else "")
    )
    args = [
        "check",
        "--ignore",
        str(ignore),
        "--manifest",
        str(FIXTURES / fixture / "targets.yaml"),
        "--now",
        "2026-12-05T12:30:00Z",
        "--format",
        fmt,
    ]
    if entries is not None:
        sidecar = tmp_path / "exceptions.yaml"
        sidecar.write_text(json.dumps({"schema_version": 1, "exceptions": entries}))
        args += ["--exceptions", str(sidecar)]
    return runner.invoke(app(), args)


def app():
    from ignoredebt.cli import app as application

    return application


def entry(**fields: object) -> dict[str, object]:
    rule = IgnoreRule("DEMO-FINDING-A", SourceLocation("ignore.yaml", 2))
    return {"rule_key": rule_key(rule), "owner": "@demo/security", **fields}


@pytest.mark.parametrize("fmt", ["json", "terminal", "markdown"])
def test_expired_matched_rule_is_visible_in_every_report(tmp_path: Path, fmt: str) -> None:
    result = invoke(tmp_path, fmt=fmt, expired=True)
    assert result.exit_code == 1, result.output
    assert "STILL_MATCHED" in result.stdout and "EXPIRED_EXCEPTION" in result.stdout
    if fmt == "json":
        data = json.loads(result.stdout)
        assert data["schema_version"] == 2
        assert data["review_candidates"] == 0 and data["exception_reviews"] == 1
        assert data["evaluated_at"] == "2026-12-05T12:30:00+00:00"


@pytest.mark.parametrize("fmt", ["json", "terminal", "markdown"])
def test_owned_and_overdue_rule_is_visible_in_every_report(tmp_path: Path, fmt: str) -> None:
    result = invoke(tmp_path, fmt=fmt, entries=[entry(review_by="2026-12-04")])
    assert result.exit_code == 1, result.output
    assert "@demo/security" in result.stdout and "OVERDUE_REVIEW" in result.stdout


def test_assigned_future_review_preserves_success(tmp_path: Path) -> None:
    result = invoke(tmp_path, entries=[entry(review_by="2026-12-06")])
    assert result.exit_code == 0, result.output
    review = json.loads(result.stdout)["decisions"][0]["exception"]
    assert review["ownership_status"] == "ASSIGNED"
    assert review["review_status"] == "SCHEDULED" and not review["flags"]


def test_empty_sidecar_enables_unassigned_review(tmp_path: Path) -> None:
    result = invoke(tmp_path, entries=[])
    assert result.exit_code == 1
    data = json.loads(result.stdout)
    assert data["decisions"][0]["exception"]["flags"] == ["MISSING_OWNER"]


def test_expired_missing_scan_remains_incomplete(tmp_path: Path) -> None:
    result = invoke(tmp_path, expired=True, entries=[], fixture="incomplete")
    assert result.exit_code == 2
    data = json.loads(result.stdout)
    assert data["review_candidates"] == 0 and data["exception_reviews"] == 1
    assert data["evaluation"] == "incomplete"


def test_sidecar_error_never_echoes_private_input(tmp_path: Path) -> None:
    result = invoke(tmp_path, entries=[entry(owner="PRIVATE_CANARY\n")])
    assert result.exit_code == 2
    assert "PRIVATE_CANARY" not in result.output


def test_sidecar_annotations_are_preserved_as_data_not_markup(tmp_path: Path) -> None:
    result = invoke(tmp_path, entries=[entry(reason="<script>literal</script>", ticket="SEC-42")])
    assert result.exit_code == 0
    review = json.loads(result.stdout)["decisions"][0]["exception"]
    assert review["reason"] == "<script>literal</script>" and review["ticket"] == "SEC-42"
    markdown = invoke(tmp_path, fmt="markdown", entries=[entry(reason="<script>literal</script>")])
    assert "<script>" not in markdown.stdout


def test_cli_rejects_timezone_free_review_clock(tmp_path: Path) -> None:
    path = tmp_path / "ignore.yaml"
    path.write_text("vulnerabilities: []")
    result = runner.invoke(
        app(),
        [
            "check",
            "--ignore",
            str(path),
            "--manifest",
            str(FIXTURES / "still-matched/targets.yaml"),
            "--now",
            "2026-12-05T12:30:00",
        ],
    )
    assert result.exit_code == 2
