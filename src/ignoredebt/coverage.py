"""Target coverage evaluation."""

from __future__ import annotations

from datetime import datetime

from ignoredebt.evidence import validate_target_evidence
from ignoredebt.models import Manifest, TargetCoverage
from ignoredebt.parsers.trivy_json import TrivyReportError, parse_trivy_report


def evaluate_coverage(
    manifest: Manifest,
    now: datetime | None = None,
) -> list[TargetCoverage]:
    """Validate evidence and parse findings for all declared targets."""
    results: list[TargetCoverage] = []
    for target in manifest.targets:
        issues = validate_target_evidence(
            target=target,
            max_scan_age_hours=manifest.max_scan_age_hours,
            now=now,
        )
        if issues:
            results.append(
                TargetCoverage(
                    target_name=target.name,
                    valid=False,
                    issues=tuple(issues),
                )
            )
            continue

        try:
            findings = parse_trivy_report(target.report, target_name=target.name)
        except TrivyReportError as exc:
            results.append(
                TargetCoverage(
                    target_name=target.name,
                    valid=False,
                    issues=(f"{target.name}: {exc}",),
                )
            )
            continue

        results.append(
            TargetCoverage(
                target_name=target.name,
                valid=True,
                findings=tuple(findings),
            )
        )
    return results
