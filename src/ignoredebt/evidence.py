"""Producer metadata (evidence) validation."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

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
    if not path.is_file():
        raise EvidenceError(f"Evidence file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise EvidenceError(f"Invalid JSON in evidence {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise EvidenceError(f"Expected JSON object in {path}")

    for field in _REQUIRED_STR_FIELDS:
        val = data.get(field)
        if not isinstance(val, str) or not val.strip():
            raise EvidenceError(f"Missing or invalid '{field}' in {path}")

    try:
        completed_at = datetime.fromisoformat(data["completed_at"].replace("Z", "+00:00"))
    except ValueError as exc:
        raise EvidenceError(f"Invalid completed_at timestamp in {path}: {exc}") from exc
    if completed_at.tzinfo is None:
        completed_at = completed_at.replace(tzinfo=UTC)

    filtered = data.get("filtered_or_suppressed", False)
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


def validate_target_evidence(
    target: TargetSpec,
    max_scan_age_hours: int,
    now: datetime | None = None,
) -> list[str]:
    """Validate a target's evidence metadata and report file integrity."""
    issues: list[str] = []
    if not target.report.is_file():
        issues.append(f"{target.name}: missing report file {target.report.name}")
    if not target.metadata.is_file():
        issues.append(f"{target.name}: missing metadata file {target.metadata.name}")
    if issues:
        return issues

    try:
        ev = parse_evidence(target.metadata)
    except EvidenceError as exc:
        return [f"{target.name}: {exc}"]

    if ev.status != "success":
        issues.append(f"{target.name}: producer status is {ev.status!r}, expected 'success'")
    if ev.report_format != "json":
        issues.append(f"{target.name}: unsupported report_format {ev.report_format!r}")
    if ev.filtered_or_suppressed:
        issues.append(f"{target.name}: report was filtered or suppressed")
    if ev.image_digest != target.image_digest:
        issues.append(f"{target.name}: image_digest mismatch between manifest and evidence")

    actual_digest = f"sha256:{hashlib.sha256(target.report.read_bytes()).hexdigest()}"
    if ev.report_digest != actual_digest:
        issues.append(f"{target.name}: report_digest does not match {target.report.name}")

    current = now if now is not None else datetime.now(UTC)
    max_age = timedelta(hours=max_scan_age_hours)
    if current - ev.completed_at > max_age:
        issues.append(f"{target.name}: scan is stale (older than {max_scan_age_hours}h)")

    return issues
