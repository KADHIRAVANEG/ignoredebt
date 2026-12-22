"""Readable, color-independent terminal review report."""

from __future__ import annotations

from ignoredebt.models import EvaluationResult, RuleDecision, Verdict
from ignoredebt.reports.safety import terminal_text


def _evidence(decision: RuleDecision) -> tuple[str, ...]:
    if decision.verdict == Verdict.STILL_MATCHED:
        return ("Matched in " + ", ".join(decision.matched_targets),)
    if decision.verdict == Verdict.UNMATCHED_IN_SCOPE:
        return ("No match in complete declared coverage",)
    return decision.reasons or ("Evaluation could not be completed",)


def _review_state(result: EvaluationResult) -> str:
    if not result.is_complete:
        return "Blocked until coverage is complete"
    if result.review_candidates or result.exception_reviews:
        return "Review required"
    return "No review candidates"


def render_terminal(result: EvaluationResult) -> str:
    """Put coverage and action before the per-rule audit trail."""
    lines = [
        "IgnoreDebt review",
        f"Coverage    {result.valid_target_count}/{result.target_count} targets verified",
        f"Evaluation  {'complete' if result.is_complete else 'incomplete'}",
        f"Action      {_review_state(result)}",
        f"Queue       {result.review_candidates} removal, {result.exception_reviews} lifecycle",
        f"Exit code   {result.exit_code}",
        "",
        "Rules",
    ]
    if not result.decisions:
        lines.append("  No ignore rules found")
    for decision in result.decisions:
        lines.append(f"  {decision.rule.id}  {decision.verdict.value}")
        lines.append(f"    Source    {decision.rule.location.file}:{decision.rule.location.line}")
        for index, detail in enumerate(_evidence(decision)):
            label = "Evidence" if index == 0 else "        "
            lines.append(f"    {label}  {detail}")

    lifecycle = [
        decision
        for decision in result.decisions
        if decision.exception
        and (decision.rule.expired_at or decision.exception.ownership_status != "NOT_TRACKED")
    ]
    if lifecycle:
        lines.extend(["", "Lifecycle review"])
        for decision in lifecycle:
            review = decision.exception
            if review is None:
                continue
            lines.append(f"  {decision.rule.id}  {', '.join(review.flags) or 'No flags'}")
            lines.append(
                f"    Expiry     {decision.rule.expired_at or '-'} ({review.expiry_status})"
            )
            lines.append(f"    Owner      {review.owner or '-'} ({review.ownership_status})")
            lines.append(f"    Review by  {review.review_by or '-'} ({review.review_status})")
    if result.coverage_issues:
        lines.extend(["", "Coverage to repair"])
        lines.extend(f"  {issue}" for issue in result.coverage_issues)
    return "\n".join(terminal_text(line) for line in lines)
