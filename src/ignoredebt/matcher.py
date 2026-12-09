"""Rule matching and overall evaluation engine."""

from __future__ import annotations

from ignoredebt.models import (
    EvaluationResult,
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
) -> EvaluationResult:
    """Evaluate ignore rules against validated target coverages."""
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
        unresolved = False
        for finding in all_findings:
            try:
                if _rule_matches_finding(rule, finding):
                    matched.append(finding.target_name)
            except ScopeError:
                unresolved = True
        matched_targets = tuple(dict.fromkeys(matched))

        if matched_targets:
            decisions.append(
                RuleDecision(
                    rule=rule,
                    verdict=Verdict.STILL_MATCHED,
                    matched_targets=matched_targets,
                )
            )
        elif not coverage_complete or unresolved:
            decisions.append(
                RuleDecision(
                    rule=rule,
                    verdict=Verdict.INCOMPLETE,
                    reasons=tuple(all_issues)
                    + (("Unresolved finding scope metadata",) if unresolved else ()),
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

    return EvaluationResult(
        decisions=tuple(decisions),
        coverage_issues=tuple(all_issues),
        target_count=len(coverages),
        valid_target_count=valid_targets,
        unsupported_rule_count=unsupported_count,
    )
