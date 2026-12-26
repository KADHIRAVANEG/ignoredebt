"""Consumer CI example runs the installed CLI and blocks uncertain evidence."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

EXAMPLE = Path(__file__).parents[2] / "examples/prepared-ci"
CLI = str(Path(sys.executable).parent / "ignoredebt")
EXPECTED = [
    "web-linux-amd64=linux/amd64@sha256:" + "1" * 64,
    "worker-linux-amd64=linux/amd64@sha256:" + "2" * 64,
]


def run_example(root: Path, expected: list[str] = EXPECTED) -> subprocess.CompletedProcess[str]:
    args = [
        sys.executable,
        str(EXAMPLE / "review.py"),
        "--bundle-root",
        str(root),
        "--cli",
        CLI,
        "--now",
        "2026-12-05T12:30:00Z",
    ]
    for value in expected:
        args.extend(("--expect", value))
    return subprocess.run(args, capture_output=True, text=True, check=False)


def make_demo(root: Path) -> None:
    subprocess.run([sys.executable, str(EXAMPLE / "make_demo.py"), str(root)], check=True)


def test_complete_and_missing_evidence(tmp_path: Path) -> None:
    ready = tmp_path / "ready"
    make_demo(ready)
    complete = run_example(ready)
    assert complete.returncode == 0
    assert "Review status: complete; candidates: 0; manifest sha256:" in complete.stdout

    missing = tmp_path / "missing"
    make_demo(missing)
    (missing / "worker-linux-amd64/scans/worker.json").unlink()
    incomplete = run_example(missing)
    assert incomplete.returncode == 2
    assert "Review status: incomplete; candidates: 0" in incomplete.stdout
    assert "DEMO-FINDING" not in incomplete.stdout


def test_tampered_report_and_missing_expected_bundle(tmp_path: Path) -> None:
    tampered = tmp_path / "tampered"
    make_demo(tampered)
    (tampered / "worker-linux-amd64/scans/worker.json").write_text("{}")
    result = run_example(tampered)
    assert result.returncode == 2
    assert "Review status: incomplete; candidates: 0" in result.stdout

    incomplete_matrix = tmp_path / "incomplete-matrix"
    make_demo(incomplete_matrix)
    result = run_example(incomplete_matrix, [*EXPECTED, "missing=linux/amd64"])
    assert result.returncode == 2
    assert "manifest: unavailable" in result.stdout
    assert not (incomplete_matrix / "targets.yaml").exists()


def test_expected_value_is_data_not_shell(tmp_path: Path) -> None:
    root = tmp_path / "injected"
    make_demo(root)
    marker = tmp_path / "should-not-exist"
    result = run_example(root, [f"web-linux-amd64;touch {marker}=linux/amd64"])
    assert result.returncode == 2
    assert "manifest: unavailable" in result.stdout
    assert not marker.exists()
