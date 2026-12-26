"""Synthetic benchmark determinism and the documented fail-closed CLI path."""

from __future__ import annotations

import hashlib
import runpy
import sys
from pathlib import Path

import pytest

_BENCHMARK = runpy.run_path(str(Path(__file__).parents[2] / "scripts/benchmark_review.py"))
run_review = _BENCHMARK["run_review"]
write_bundle = _BENCHMARK["write_bundle"]


def test_generated_bundle_is_deterministic_and_bounded(tmp_path: Path) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    one = write_bundle(first, 10, 30, 48174)
    two = write_bundle(second, 10, 30, 48174)
    assert one == two
    for name in (".trivyignore.yaml", "report.json", "report.evidence.json", "targets.yaml"):
        assert (
            hashlib.sha256((first / name).read_bytes()).digest()
            == hashlib.sha256((second / name).read_bytes()).digest()
        )
    with pytest.raises(ValueError):
        write_bundle(tmp_path / "too-large", 601, 30, 48174)


def test_installed_cli_blocks_missing_evidence(tmp_path: Path) -> None:
    expected = write_bundle(tmp_path, 10, 30, 48174)
    executable = str(Path(sys.executable).parent / "ignoredebt")
    complete = run_review(executable, tmp_path, missing=False, timeout=30)
    assert complete["exit_code"] == 1
    assert complete["review_candidates"] == expected["expected_candidates"]
    assert complete["peak_kib"] > 0
    incomplete = run_review(executable, tmp_path, missing=True, timeout=30)
    assert incomplete["exit_code"] == 2
    assert incomplete["evaluation"] == "incomplete"
    assert incomplete["review_candidates"] == 0
