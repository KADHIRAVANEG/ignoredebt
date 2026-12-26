"""An unverified escaped path literal must never become a removal candidate."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

FIXTURE = Path(__file__).parents[1] / "fixtures/still-matched"
ESCAPED_LITERAL = r"app/file\[ab\].json"


@pytest.mark.parametrize("missing_evidence", [False, True])
def test_escaped_bracket_literal_fails_closed(tmp_path: Path, missing_evidence: bool) -> None:
    bundle = tmp_path / "synthetic"
    shutil.copytree(FIXTURE, bundle)
    (bundle / ".trivyignore.yaml").write_text(
        json.dumps({"vulnerabilities": [{"id": "DEMO-FINDING-A", "paths": [ESCAPED_LITERAL]}]})
    )
    if missing_evidence:
        (bundle / "scans/worker.json").unlink()

    cli = Path(sys.executable).parent / "ignoredebt"
    result = subprocess.run(
        [
            str(cli),
            "check",
            "--ignore",
            str(bundle / ".trivyignore.yaml"),
            "--manifest",
            str(bundle / "targets.yaml"),
            "--now",
            "2026-12-05T12:30:00Z",
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    review = json.loads(result.stdout)
    assert result.returncode == review["exit_code"] == 2
    assert review["evaluation"] == "incomplete"
    assert review["review_candidates"] == 0
    assert review["decisions"][0]["verdict"] == "UNSUPPORTED"
    assert "unsupported or invalid paths scope" in review["decisions"][0]["reasons"]
    assert ESCAPED_LITERAL not in result.stdout
    assert bool(review["targets"]["coverage_issues"]) is missing_evidence
