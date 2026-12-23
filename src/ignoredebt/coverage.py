"""Target coverage evaluation."""

from __future__ import annotations

from datetime import datetime

from ignoredebt.evidence import parse_evidence, validate_target_evidence
from ignoredebt.filesystem import snapshot_inputs
from ignoredebt.models import Manifest, TargetCoverage
from ignoredebt.parsers.trivy_json import TrivyReportError, parse_trivy_report


@snapshot_inputs
def evaluate_coverage(
    manifest: Manifest,
    now: datetime | None = None,
) -> list[TargetCoverage]:
    """Validate evidence and parse findings for all declared targets."""
    results: list[TargetCoverage] = []
    contexts: set[tuple[str, str]] = set()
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

        evidence = parse_evidence(target.metadata)
        contexts.add((evidence.scanner_version, evidence.db_digest))
        try:
            findings = parse_trivy_report(target.report, target_name=target.name)
        except TrivyReportError as exc:
            results.append(
                TargetCoverage(
                    target_name=target.name,
                    valid=False,
                    issues=(
                        f"{target.name}: invalid report {target.report.name}: {exc}; "
                        "next: regenerate the Trivy JSON report and evidence",
                    ),
                )
            )
            continue

        results.append(
            TargetCoverage(
                target_name=target.name,
                valid=True,
                findings=tuple(findings),
                report_file=target.report.name,
            )
        )
    if len(contexts) > 1:
        results = [
            TargetCoverage(
                target_name=result.target_name,
                valid=False,
                issues=result.issues
                + (
                    f"{result.target_name}: inconsistent scanner/database contexts across "
                    "targets; next: rescan all targets with the same Trivy version and database",
                ),
            )
            for result in results
        ]
    return results
