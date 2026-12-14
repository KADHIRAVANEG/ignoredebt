"""Producer contract tests; real-scanner regressions live in integration fixtures."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from ignoredebt.coverage import evaluate_coverage
from ignoredebt.parsers.manifest import parse_manifest
from ignoredebt.scanner import ScanError, report_identity, scan_image

DIGEST = "sha256:" + "1" * 64
IMAGE = "alpine@" + DIGEST


def prepare(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, mismatch: bool = False, failed: bool = False
) -> tuple[Path, list[Any]]:
    cache = tmp_path / "cache"
    (cache / "db").mkdir(parents=True)
    (cache / "db/trivy.db").write_bytes(b"unit-test-db")
    calls: list[Any] = []
    monkeypatch.setattr("ignoredebt.scanner.shutil.which", lambda _: "/bin/trivy-test")

    def run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append((args, kwargs))
        if "--version" in args:
            return subprocess.CompletedProcess(args, 0, b"Version: 0.77.0\n")
        report = Path(args[args.index("--output") + 1])
        report.write_text(
            json.dumps(
                {
                    "SchemaVersion": 2,
                    "Results": [],
                    "Metadata": {
                        "RepoDigests": ["alpine@" + DIGEST],
                        "ImageConfig": {
                            "os": "linux",
                            "architecture": "arm64" if mismatch else "amd64",
                        },
                    },
                }
            )
        )
        return subprocess.CompletedProcess(args, 1 if failed else 0)

    monkeypatch.setattr("ignoredebt.scanner.subprocess.run", run)
    return cache, calls


def test_controlled_scan_binds_and_checks_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache, calls = prepare(tmp_path, monkeypatch)
    monkeypatch.setenv("TRIVY_SEVERITY", "CRITICAL")
    monkeypatch.setenv("TRIVY_IGNORE_UNFIXED", "true")
    monkeypatch.setenv("REGISTRY_TOKEN", "PRIVATE_CANARY")
    output = tmp_path / "bundle"
    manifest = scan_image(IMAGE, output, cache, "trivy", "linux/amd64")
    assert all(
        item.valid for item in evaluate_coverage(parse_manifest(manifest), datetime.now(UTC))
    )
    args, options = calls[-1]
    assert "--skip-db-update" in args and "--offline-scan" in args
    assert args[args.index("--severity") + 1] == "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL"
    assert "TRIVY_SEVERITY" not in options["env"]
    assert "REGISTRY_TOKEN" not in options["env"]
    assert "PRIVATE_CANARY" not in "".join(p.read_text() for p in output.iterdir())


@pytest.mark.parametrize("mismatch,failed", [(True, False), (False, True)])
def test_bad_scan_publishes_no_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mismatch: bool, failed: bool
) -> None:
    cache, _ = prepare(tmp_path, monkeypatch, mismatch=mismatch, failed=failed)
    output = tmp_path / "bundle"
    with pytest.raises(ScanError):
        scan_image(IMAGE, output, cache, "trivy", "linux/amd64")
    assert not output.exists()


def test_requires_immutable_identity_before_execution(tmp_path: Path) -> None:
    with pytest.raises(ScanError, match="immutable"):
        scan_image("alpine:latest", tmp_path / "out", tmp_path, "trivy", "linux/amd64")


def test_report_identity_missing_metadata_is_unresolved(tmp_path: Path) -> None:
    path = tmp_path / "report.json"
    path.write_text('{"SchemaVersion":2,"Results":[]}')
    digests, platform = report_identity(path)
    assert not digests and platform == "/"


def test_database_mutation_prevents_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache, _ = prepare(tmp_path, monkeypatch)
    run = subprocess.run

    def mutate(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        result = run(args, **kwargs)
        if "image" in args:
            (cache / "db/trivy.db").write_bytes(b"changed-db")
        return result

    monkeypatch.setattr("ignoredebt.scanner.subprocess.run", mutate)
    with pytest.raises(ScanError, match="Database changed"):
        scan_image(IMAGE, tmp_path / "bundle", cache, "trivy", "linux/amd64")
    assert not (tmp_path / "bundle").exists()


def test_report_mutation_after_validation_prevents_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ignoredebt.filesystem import InputError
    from ignoredebt.scanner import parse_trivy_report

    cache, _ = prepare(tmp_path, monkeypatch)

    def mutate(path: Path, target_name: str) -> Any:
        result = parse_trivy_report(path, target_name)
        path.write_text("{}")
        return result

    monkeypatch.setattr("ignoredebt.scanner.parse_trivy_report", mutate)
    with pytest.raises(InputError):
        scan_image(IMAGE, tmp_path / "bundle", cache, "trivy", "linux/amd64")
    assert not (tmp_path / "bundle").exists()


@pytest.mark.parametrize("phase", ["version", "image"])
def test_scanner_timeout_publishes_no_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str
) -> None:
    cache, _ = prepare(tmp_path, monkeypatch)
    run = subprocess.run

    def time_out(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        if (phase == "version" and "--version" in args) or (phase == "image" and "image" in args):
            raise subprocess.TimeoutExpired(args, kwargs["timeout"])
        return run(args, **kwargs)

    monkeypatch.setattr("ignoredebt.scanner.subprocess.run", time_out)
    output = tmp_path / "bundle"
    with pytest.raises(subprocess.TimeoutExpired):
        scan_image(IMAGE, output, cache, "trivy", "linux/amd64")
    assert not output.exists()
