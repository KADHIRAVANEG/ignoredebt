"""The live oracle runner records uncertain conversions as failures."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


def test_timeout_is_recorded_without_an_observed_match(tmp_path: Path) -> None:
    fake_trivy = tmp_path / "trivy"
    fake_trivy.write_text(
        '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "Version: 0.77.0"; exit 0; fi\nsleep 2\n'
    )
    fake_trivy.chmod(0o700)
    results = tmp_path / "results.jsonl"
    script = Path(__file__).resolve().parents[2] / "scripts/verify_scope_oracle.py"
    completed = subprocess.run(
        [
            sys.executable,
            str(script),
            "--trivy",
            str(fake_trivy),
            "--case",
            "id-only",
            "--timeout",
            "1",
            "--results",
            str(results),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert completed.returncode == 1
    events = [json.loads(line) for line in results.read_text().splitlines()]
    assert [event["event"] for event in events] == ["header", "start", "result"]
    assert events[-1]["case"] == "id-only"
    assert events[-1]["status"] == "timeout"
    assert events[-1]["observed_match"] is None
    assert events[-1]["expected_match"] is True
