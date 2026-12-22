"""Unit tests for parsers and evidence validation edge cases."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ignoredebt.evidence import validate_target_evidence
from ignoredebt.models import TargetSpec
from ignoredebt.parsers.ignore_yaml import IgnoreParseError, parse_ignore_file
from ignoredebt.parsers.manifest import ManifestError, parse_manifest
from ignoredebt.parsers.trivy_json import TrivyReportError, parse_trivy_report

_IMG_DIGEST = "sha256:" + "1" * 64
_DB_DIGEST = "sha256:" + "a" * 64
_NOW = datetime(2026, 12, 5, 12, 30, 0, tzinfo=UTC)


def _write_scan_and_evidence(
    tmp_path: Path,
    *,
    completed_at: str = "2026-12-05T12:00:00Z",
    status: str = "success",
    filtered: bool = False,
    image_digest: str = _IMG_DIGEST,
    tamper_digest: bool = False,
) -> TargetSpec:
    report = tmp_path / "web.json"
    report.write_text(json.dumps({"SchemaVersion": 2, "Results": []}), encoding="utf-8")
    digest = hashlib.sha256(report.read_bytes()).hexdigest()
    if tamper_digest:
        digest = "0" * 64

    meta = tmp_path / "web.evidence.json"
    meta.write_text(
        json.dumps(
            {
                "image_digest": image_digest,
                "platform": "linux/amd64",
                "report_digest": f"sha256:{digest}",
                "completed_at": completed_at,
                "status": status,
                "scanner_version": "trivy 0.58.0",
                "report_format": "json",
                "db_digest": _DB_DIGEST,
                "filtered_or_suppressed": filtered,
            }
        ),
        encoding="utf-8",
    )
    return TargetSpec(name="web", image_digest=_IMG_DIGEST, report=report, metadata=meta)


def test_stale_scan_rejected(tmp_path: Path) -> None:
    target = _write_scan_and_evidence(tmp_path, completed_at="2026-12-04T00:00:00Z")
    issues = validate_target_evidence(target, max_scan_age_hours=24, now=_NOW)
    assert any("stale" in i for i in issues)
    assert any("web.evidence.json" in i and "next: rerun" in i for i in issues)


def test_report_digest_mismatch_rejected(tmp_path: Path) -> None:
    target = _write_scan_and_evidence(tmp_path, tamper_digest=True)
    issues = validate_target_evidence(target, max_scan_age_hours=24, now=_NOW)
    assert any("report_digest" in i for i in issues)
    assert any("web.json" in i and "next: restore" in i for i in issues)


def test_image_digest_mismatch_rejected(tmp_path: Path) -> None:
    target = _write_scan_and_evidence(tmp_path, image_digest="sha256:" + "9" * 64)
    issues = validate_target_evidence(target, max_scan_age_hours=24, now=_NOW)
    assert any("image_digest mismatch" in i for i in issues)


def test_filtered_and_failed_status_rejected(tmp_path: Path) -> None:
    t_filtered = _write_scan_and_evidence(tmp_path, filtered=True)
    assert any("filtered" in i for i in validate_target_evidence(t_filtered, 24, now=_NOW))

    t_failed = _write_scan_and_evidence(tmp_path, status="failed")
    assert any("status" in i for i in validate_target_evidence(t_failed, 24, now=_NOW))


def test_manifest_path_traversal_rejected(tmp_path: Path) -> None:
    manifest = tmp_path / "targets.yaml"
    manifest.write_text(
        f"""schema_version: 1
policy:
  max_scan_age_hours: 24
targets:
  - name: web
    image_digest: "{_IMG_DIGEST}"
    report: ../secret.json
    metadata: scans/web.evidence.json
""",
        encoding="utf-8",
    )
    with pytest.raises(ManifestError, match="escapes manifest root"):
        parse_manifest(manifest)


def test_manifest_duplicate_target_and_bad_digest_rejected(tmp_path: Path) -> None:
    dup = tmp_path / "dup.yaml"
    dup.write_text(
        f"""schema_version: 1
targets:
  - name: web
    image_digest: "{_IMG_DIGEST}"
    report: a.json
    metadata: a.evidence.json
  - name: web
    image_digest: "{_IMG_DIGEST}"
    report: b.json
    metadata: b.evidence.json
""",
        encoding="utf-8",
    )
    with pytest.raises(ManifestError, match="Duplicate target"):
        parse_manifest(dup)

    bad = tmp_path / "bad.yaml"
    bad.write_text(
        """schema_version: 1
targets:
  - name: web
    image_digest: "sha256:not-a-valid-hex"
    report: a.json
    metadata: a.evidence.json
""",
        encoding="utf-8",
    )
    with pytest.raises(ManifestError, match="invalid image_digest"):
        parse_manifest(bad)


def test_manifest_rejects_report_metadata_path_overlap(tmp_path: Path) -> None:
    manifest = tmp_path / "targets.yaml"
    manifest.write_text(
        f'''schema_version: 1
targets:
  - name: web
    image_digest: "{_IMG_DIGEST}"
    report: scans/shared.json
    metadata: scans/web.evidence.json
  - name: worker
    image_digest: "{_IMG_DIGEST}"
    report: scans/worker.json
    metadata: scans/shared.json
'''
    )
    with pytest.raises(ManifestError, match="must be distinct"):
        parse_manifest(manifest)


def test_yaml_tag_injection_and_malformed_json_rejected(tmp_path: Path) -> None:
    ignore_file = tmp_path / ".trivyignore.yaml"
    ignore_file.write_text(
        "vulnerabilities:\n  - id: !!python/object/apply:os.system ['echo pwn']\n",
        encoding="utf-8",
    )
    with pytest.raises(IgnoreParseError):
        parse_ignore_file(ignore_file)

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(TrivyReportError, match="Invalid JSON"):
        parse_trivy_report(bad_json, target_name="web")
