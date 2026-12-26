"""Synthetic golden cases for the separate review-comparison prototype."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

CASES = json.loads((Path(__file__).parents[1] / "fixtures/baseline/scenarios.json").read_text())
SCRIPT = Path(__file__).parents[2] / "scripts/compare_review_baseline.py"
KEY = "sha256:" + "c" * 64


def _envelope(verdict: str | None, *, basis: dict | None = None, age: int = 24) -> dict:
    target = {
        "name": "web",
        "platform": "linux/amd64",
        "image_digest": "sha256:" + "a" * 64,
        "scanner_version": "trivy 0.77.0",
        "db_digest": "sha256:" + "b" * 64,
        "report_format": "json",
        "filtered_or_suppressed": False,
    }
    target.update(basis or {})
    decisions = []
    if verdict is not None:
        decisions.append(
            {
                "id": "DEMO",
                "verdict": verdict,
                "source": {"file": ".trivyignore.yaml", "line": 2},
                "exception": {"rule_key": KEY},
            }
        )
    complete = verdict != "INCOMPLETE"
    candidates = int(verdict == "UNMATCHED_IN_SCOPE")
    return {
        "schema_version": 1,
        "basis": {"max_scan_age_hours": age, "targets": [target]},
        "review": {
            "schema_version": 2,
            "evaluation": "complete" if complete else "incomplete",
            "exit_code": (1 if candidates else 0) if complete else 2,
            "review_candidates": candidates,
            "targets": {
                "total": 1,
                "valid": 1 if complete else 0,
                "coverage_issues": [] if complete else ["synthetic missing target"],
            },
            "decisions": decisions,
        },
    }


def _run(tmp_path: Path, old: dict, new: dict) -> tuple[int, dict]:
    baseline, current = tmp_path / "baseline.json", tmp_path / "current.json"
    baseline.write_text(json.dumps(old))
    current.write_text(json.dumps(new))
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--baseline",
            str(baseline),
            "--current",
            str(current),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode, json.loads(result.stdout)


def _run_terminal(tmp_path: Path, old: dict, new: dict) -> subprocess.CompletedProcess[str]:
    baseline, current = tmp_path / "baseline.json", tmp_path / "current.json"
    baseline.write_text(json.dumps(old))
    current.write_text(json.dumps(new))
    return subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--baseline",
            str(baseline),
            "--current",
            str(current),
            "--format",
            "terminal",
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def test_terminal_changes_escape_caller_text(tmp_path: Path) -> None:
    old, new = _envelope("STILL_MATCHED"), _envelope("UNMATCHED_IN_SCOPE")
    unsafe = "DEMO\nIssue: forged\x1b[31m"
    old["review"]["decisions"][0]["id"] = unsafe
    new["review"]["decisions"][0]["id"] = unsafe
    result = _run_terminal(tmp_path, old, new)
    assert result.returncode == 0
    assert "new_unmatched_review_signal: DEMO?Issue: forged?[31m" in result.stdout
    assert "\x1b" not in result.stdout
    assert "\nIssue: forged" not in result.stdout


@pytest.mark.parametrize(
    ("before", "after", "issue"),
    [
        ("INCOMPLETE", "STILL_MATCHED", "baseline:incomplete"),
        ("STILL_MATCHED", "INCOMPLETE", "current:incomplete"),
    ],
)
def test_terminal_incomplete_exits_two(tmp_path: Path, before: str, after: str, issue: str) -> None:
    result = _run_terminal(tmp_path, _envelope(before), _envelope(after))
    assert result.returncode == 2
    assert f"Issue: {issue}" in result.stdout
    assert "Changes:" not in result.stdout


def test_terminal_incompatible_basis_exits_two(tmp_path: Path) -> None:
    old = _envelope("STILL_MATCHED")
    new = _envelope("UNMATCHED_IN_SCOPE", basis={"platform": "linux/arm64"})
    result = _run_terminal(tmp_path, old, new)
    assert result.returncode == 2
    assert "Issue: web:platform_changed" in result.stdout
    assert "new_unmatched_review_signal" not in result.stdout


def test_oversized_baseline_is_blocked(tmp_path: Path) -> None:
    old, new = _envelope("STILL_MATCHED"), _envelope("STILL_MATCHED")
    baseline, current = tmp_path / "baseline.json", tmp_path / "current.json"
    baseline.write_text(json.dumps(old) + " " * (2 * 1024 * 1024))
    current.write_text(json.dumps(new))
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--baseline", str(baseline), "--current", str(current)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert json.loads(result.stdout)["changes"] == []


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_synthetic_comparison_golden_cases(tmp_path: Path, case: dict) -> None:
    old = _envelope(case["before"])
    current_basis = dict(case.get("current_basis", {}))
    if "current_target_name" in case:
        current_basis["name"] = case["current_target_name"]
    new = _envelope(case["after"], basis=current_basis, age=case.get("current_age", 24))
    code, result = _run(tmp_path, old, new)
    if "issues" in case:
        assert code == 2
        assert result == {
            "schema_version": 1,
            "status": "blocked",
            "issues": case["issues"],
            "changes": [],
        }
    else:
        assert code == 0
        assert result == {
            "schema_version": 1,
            "status": "comparable",
            "issues": [],
            "changes": [
                {
                    "rule_key": KEY,
                    "id": "DEMO",
                    "source": {"file": ".trivyignore.yaml", "line": 2},
                    "before": case["before"],
                    "after": case["after"],
                    "change": case["change"],
                }
            ],
        }


def test_inconsistent_candidate_count_blocks_comparison(tmp_path: Path) -> None:
    old, new = _envelope("STILL_MATCHED"), _envelope("UNMATCHED_IN_SCOPE")
    new["review"]["review_candidates"] = 0
    code, result = _run(tmp_path, old, new)
    assert code == 2
    assert result["issues"] == ["current:invalid_candidate_count"]
    assert result["changes"] == []


def test_duplicate_rule_identity_blocks_comparison(tmp_path: Path) -> None:
    old, new = _envelope("STILL_MATCHED"), _envelope("STILL_MATCHED")
    new["review"]["decisions"].append(new["review"]["decisions"][0])
    code, result = _run(tmp_path, old, new)
    assert code == 2
    assert result["issues"] == ["current:duplicate_rule_identity"]
    assert result["changes"] == []


def test_claimed_complete_with_incomplete_decision_blocks(tmp_path: Path) -> None:
    old, new = _envelope("STILL_MATCHED"), _envelope("INCOMPLETE")
    new["review"]["evaluation"] = "complete"
    new["review"]["exit_code"] = 0
    new["review"]["targets"]["valid"] = 1
    new["review"]["targets"]["coverage_issues"] = []
    code, result = _run(tmp_path, old, new)
    assert code == 2
    assert result["issues"] == ["current:incomplete"]
    assert result["changes"] == []
