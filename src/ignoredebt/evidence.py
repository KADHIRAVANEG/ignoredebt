"""Producer metadata (evidence) validation."""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from ignoredebt.filesystem import snapshot_inputs
from ignoredebt.inputs import InputError, load_json, read_bytes
from ignoredebt.models import ScanEvidence, TargetSpec


class EvidenceError(ValueError):
    """Raised when producer metadata is missing or malformed."""


_REQUIRED_STR_FIELDS = (
    "image_digest",
    "platform",
    "report_digest",
    "completed_at",
    "status",
    "scanner_version",
    "report_format",
    "db_digest",
)


def parse_evidence(path: Path) -> ScanEvidence:
    """Parse a *.evidence.json file."""
    try:
        data = load_json(path, 1024 * 1024)
    except InputError as exc:
        raise EvidenceError("Invalid evidence input") from exc

    return parse_evidence_data(data, path)


def parse_evidence_data(data: Any, path: Path = Path("evidence.json")) -> ScanEvidence:
    """Validate already captured producer data without temporary filesystem inputs."""
    if not isinstance(data, dict):
        raise EvidenceError(f"Expected JSON object in {path}")

    for field in _REQUIRED_STR_FIELDS:
        val = data.get(field)
        if not isinstance(val, str) or not val.strip():
            raise EvidenceError(f"Missing or invalid '{field}' in {path}")

    try:
        completed_at = datetime.fromisoformat(data["completed_at"].replace("Z", "+00:00"))
    except ValueError as exc:
        raise EvidenceError("Invalid completed_at timestamp") from exc
    if completed_at.tzinfo is None:
        raise EvidenceError("completed_at must include a timezone")

    for key in ("image_digest", "report_digest", "db_digest"):
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", data[key]):
            raise EvidenceError("Invalid evidence digest")
    if not re.fullmatch(r"trivy [0-9]+\.[0-9]+\.[0-9]+", data["scanner_version"]):
        raise EvidenceError("scanner_version must identify a Trivy release")
    if data["db_digest"] == "sha256:" + "0" * 64:
        raise EvidenceError("Placeholder database digest is unsupported")
    if data["scanner_version"] not in {"trivy 0.58.0", "trivy 0.77.0"}:
        raise EvidenceError("Unsupported scanner version; expected trivy 0.58.0 or 0.77.0")
    if data["scanner_version"] == "trivy 0.77.0":
        from ignoredebt.scanner import PROFILE

        if data.get("producer_profile") != PROFILE:
            raise EvidenceError("Missing supported producer profile")
        expected = {
            "scanners": ["vuln"],
            "all_severities": True,
            "ignore_unfixed": False,
            "ignore_status": [],
            "ignorefile": "empty",
            "ignore_policy": "disabled",
            "vex": [],
            "skip_files": [],
            "skip_dirs": [],
            "config": "empty",
            "environment": "isolated",
            "offline_scan": True,
        }
        if data.get("scan_settings") != expected:
            raise EvidenceError("Unsupported or filtered producer settings")
    filtered = data.get("filtered_or_suppressed")
    if not isinstance(filtered, bool):
        raise EvidenceError(f"'filtered_or_suppressed' must be boolean in {path}")

    return ScanEvidence(
        image_digest=data["image_digest"],
        platform=data["platform"],
        report_digest=data["report_digest"],
        completed_at=completed_at,
        status=data["status"],
        scanner_version=data["scanner_version"],
        report_format=data["report_format"],
        db_digest=data["db_digest"],
        filtered_or_suppressed=filtered,
    )


@snapshot_inputs
def validate_target_evidence(
    target: TargetSpec,
    max_scan_age_hours: int,
    now: datetime | None = None,
) -> list[str]:
    """Validate a target's evidence metadata and report file integrity."""
    issues: list[str] = []
    if not target.report.is_file():
        issues.append(
            f"{target.name}: missing report file {target.report.name}; "
            "next: regenerate this target's scan bundle"
        )
    if not target.metadata.is_file():
        issues.append(
            f"{target.name}: missing metadata file {target.metadata.name}; "
            "next: regenerate this target's scan bundle"
        )
    if issues:
        return issues

    try:
        ev = parse_evidence(target.metadata)
    except EvidenceError as exc:
        return [
            f"{target.name}: invalid metadata file {target.metadata.name}: {exc}; "
            "next: regenerate and review this target's evidence"
        ]

    if ev.status != "success":
        issues.append(
            f"{target.name}: producer status is not success in {target.metadata.name}; "
            "next: rerun the failed scan"
        )
    if ev.report_format != "json":
        issues.append(
            f"{target.name}: unsupported report format in {target.metadata.name}; "
            "next: produce an unfiltered Trivy JSON report"
        )
    if ev.filtered_or_suppressed:
        issues.append(
            f"{target.name}: report was filtered or suppressed in {target.metadata.name}; "
            "next: rerun without filtering or suppression"
        )
    if ev.image_digest != target.image_digest:
        issues.append(
            f"{target.name}: image_digest mismatch between manifest and {target.metadata.name}; "
            "next: compare image identities and rebuild the target bundle"
        )

    try:
        report_bytes = read_bytes(target.report, 50 * 1024 * 1024)
    except InputError:
        return [
            f"{target.name}: report {target.report.name} is unreadable or exceeds size limit; "
            "next: regenerate a readable report within the supported size limit"
        ]
    if ev.scanner_version == "trivy 0.77.0":
        from ignoredebt.scanner import ScanError, report_identity

        try:
            digests, platform = report_identity(target.report)
        except (ScanError, InputError, AttributeError, TypeError):
            return [
                f"{target.name}: invalid identity metadata in {target.report.name}; "
                "next: regenerate this target's scan bundle"
            ]
        if ev.image_digest not in digests:
            issues.append(
                f"{target.name}: report image identity mismatch in {target.report.name}; "
                "next: compare the pinned image digest and rerun the scan"
            )
        if ev.platform != platform or target.platform != platform:
            issues.append(
                f"{target.name}: report/evidence/manifest platform mismatch for "
                f"{target.report.name}; next: compare declared platforms and rerun this target"
            )
    actual_digest = f"sha256:{hashlib.sha256(report_bytes).hexdigest()}"
    if ev.report_digest != actual_digest:
        issues.append(
            f"{target.name}: report_digest does not match {target.report.name}; "
            "next: restore the original report or regenerate the scan bundle"
        )

    current = now if now is not None else datetime.now(UTC)
    if ev.completed_at > current + timedelta(minutes=5):
        issues.append(
            f"{target.name}: scan timestamp is in the future in {target.metadata.name}; "
            "next: check producer clock and rerun the scan"
        )
    max_age = timedelta(hours=max_scan_age_hours)
    if current - ev.completed_at > max_age:
        issues.append(
            f"{target.name}: scan is stale (older than {max_scan_age_hours}h) in "
            f"{target.metadata.name}; next: rerun the scan for this target"
        )

    return issues
