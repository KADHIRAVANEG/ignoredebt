"""Fail-closed CI review of already prepared single-target evidence bundles."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any


def run(command: list[str]) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            command, capture_output=True, text=True, errors="replace", timeout=30, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def review(root: Path, cli: str, expected: list[str], now: str | None) -> int:
    """Print a fixed-vocabulary summary; never echo raw evidence or CLI diagnostics."""
    manifest = root / "targets.yaml"
    build = [cli, "build-manifest", "--output", str(manifest)]
    for target in expected:
        build.extend(("--expect", target))
    built = run(build)
    if built is None or built.returncode != 0:
        print("Review status: incomplete; candidates: 0; manifest: unavailable")
        return 2

    try:
        digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    except OSError:
        print("Review status: incomplete; candidates: 0; manifest: unavailable")
        return 2
    check = [
        cli,
        "check",
        "--ignore",
        str(root / ".trivyignore.yaml"),
        "--manifest",
        str(manifest),
        "--format",
        "json",
    ]
    if now is not None:
        check.extend(("--now", now))
    result = run(check)
    try:
        if hashlib.sha256(manifest.read_bytes()).hexdigest() != digest:
            print("Review status: incomplete; candidates: 0; manifest: changed")
            return 2
    except OSError:
        print("Review status: incomplete; candidates: 0; manifest: unavailable")
        return 2
    status = "incomplete"
    candidates = 0
    exit_code = 2
    if result is not None:
        try:
            parsed: Any = json.loads(result.stdout)
            if not isinstance(parsed, dict):
                raise ValueError("Review output is not an object")
            report: dict[str, Any] = parsed
            count = report.get("review_candidates")
            if (
                result.returncode in (0, 1)
                and report.get("schema_version") == 2
                and report.get("evaluation") == "complete"
                and report.get("exit_code") == result.returncode
                and type(count) is int
                and count >= 0
            ):
                status = "review needed" if result.returncode == 1 else "complete"
                candidates = count
                exit_code = result.returncode
        except (ValueError, TypeError):
            pass
    print(f"Review status: {status}; candidates: {candidates}; manifest sha256: {digest}")
    return exit_code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle-root", required=True, type=Path)
    parser.add_argument("--cli", required=True, help="Pinned installed IgnoreDebt executable")
    parser.add_argument("--expect", action="append", required=True, help="NAME=PLATFORM@DIGEST")
    parser.add_argument("--now", help="Synthetic demo clock only; omit in real reviews")
    args = parser.parse_args()
    raise SystemExit(review(args.bundle_root.resolve(), args.cli, args.expect, args.now))
