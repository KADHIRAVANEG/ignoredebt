"""Rule matching and overall evaluation engine."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

from ignoredebt.exceptions import Ownership, is_past, rule_key
from ignoredebt.models import (
    EvaluationResult,
    ExceptionReview,
    Finding,
    IgnoreRule,
    RuleDecision,
    TargetCoverage,
    Verdict,
)
from ignoredebt.scopes import ScopeError, path_matches, purl_matches


def _rule_matches_finding(rule: IgnoreRule, finding: Finding) -> bool:
    if finding.vulnerability_id != rule.id:
        return False
    path_ok = not rule.paths or any(
        path_matches(pattern, path)
        for pattern in rule.paths
        for path in (finding.artifact_target or "", finding.pkg_path or "")
    )
    if not path_ok:
        return False
    return not rule.purls or any(purl_matches(pattern, finding.pkg_purl) for pattern in rule.purls)


def evaluate_rules(
    rules: list[IgnoreRule],
    coverages: list[TargetCoverage],
    now: datetime | None = None,
    ownership: dict[str, Ownership] | None = None,
) -> EvaluationResult:
    """Evaluate ignore rules against validated target coverages."""
    current = now if now is not None else datetime.now(UTC)
    if current.tzinfo is None:
        raise ValueError("Review clock requires an explicit timezone")
    all_issues: list[str] = []
    valid_targets = 0
    all_findings: list[Finding] = []

    for cov in coverages:
        if cov.valid:
            valid_targets += 1
            all_findings.extend(cov.findings)
        else:
            all_issues.extend(cov.issues)

    if not coverages:
        all_issues.append("No required target coverage supplied")
    for cov in coverages:
        if not cov.valid and not cov.issues:
            all_issues.append("Invalid target coverage without diagnostic")
    coverage_complete = bool(coverages) and not all_issues
    decisions: list[RuleDecision] = []
    unsupported_count = 0
    report_files = {cov.target_name: cov.report_file for cov in coverages}

    for rule in rules:
        if not rule.is_supported:
            unsupported_count += 1
            decisions.append(
                RuleDecision(
                    rule=rule,
                    verdict=Verdict.UNSUPPORTED,
                    reasons=rule.unsupported_reasons,
                )
            )
            continue

        matched: list[str] = []
        unresolved_targets: set[str] = set()
        for finding in all_findings:
            try:
                if _rule_matches_finding(rule, finding):
                    matched.append(finding.target_name)
            except ScopeError:
                unresolved_targets.add(finding.target_name)
        matched_targets = tuple(dict.fromkeys(matched))

        if matched_targets:
            decisions.append(
                RuleDecision(
                    rule=rule,
                    verdict=Verdict.STILL_MATCHED,
                    matched_targets=matched_targets,
                )
            )
        elif not coverage_complete or unresolved_targets:
            unresolved_reasons = tuple(
                f"{name}: unresolved PURL/path metadata in "
                f"{report_files.get(name) or 'declared report'}; "
                "next: review scope fields and regenerate this target's scan bundle"
                for name in sorted(unresolved_targets)
            )
            decisions.append(
                RuleDecision(
                    rule=rule,
                    verdict=Verdict.INCOMPLETE,
                    reasons=tuple(all_issues) + unresolved_reasons,
                )
            )
        else:
            decisions.append(
                RuleDecision(
                    rule=rule,
                    verdict=Verdict.UNMATCHED_IN_SCOPE,
                    reasons=(f"no matches in {valid_targets} required targets",),
                )
            )

    reviewed = []
    for decision in decisions:
        rule = decision.rule
        key = rule_key(rule)
        metadata = ownership.get(key) if ownership is not None else None
        expired = bool(rule.expired_at and is_past(rule.expired_at, current))
        overdue = bool(metadata and metadata.review_by and is_past(metadata.review_by, current))
        unassigned = ownership is not None and metadata is None
        flags = tuple(
            flag
            for flag, present in (
                ("EXPIRED_EXCEPTION", expired),
                ("MISSING_OWNER", unassigned),
                ("OVERDUE_REVIEW", overdue),
            )
            if present
        )
        review = ExceptionReview(
            rule_key=key,
            expiry_status="EXPIRED" if expired else "ACTIVE" if rule.expired_at else "NO_EXPIRY",
            ownership_status="NOT_TRACKED"
            if ownership is None
            else "ASSIGNED"
            if metadata
            else "UNASSIGNED",
            review_status="OVERDUE"
            if overdue
            else "SCHEDULED"
            if metadata and metadata.review_by
            else "NOT_SCHEDULED",
            owner=metadata.owner if metadata else None,
            review_by=metadata.review_by if metadata else None,
            reason=metadata.reason if metadata else None,
            ticket=metadata.ticket if metadata else None,
            flags=flags,
        )
        reviewed.append(replace(decision, exception=review))

    return EvaluationResult(
        decisions=tuple(reviewed),
        evaluated_at=current.astimezone(UTC).isoformat(),
        coverage_issues=tuple(all_issues),
        target_count=len(coverages),
        valid_target_count=valid_targets,
        unsupported_rule_count=unsupported_count,
    )
