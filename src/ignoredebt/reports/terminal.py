"""Terminal report renderer."""

from __future__ import annotations

from ignoredebt.models import EvaluationResult, RuleDecision, Verdict
from ignoredebt.reports.safety import terminal_text


def _evidence_text(decision: RuleDecision) -> str:
    if decision.verdict == Verdict.STILL_MATCHED:
        return ", ".join(decision.matched_targets)
    if decision.reasons:
        return "; ".join(decision.reasons)
    return "-"


def render_terminal(result: EvaluationResult) -> str:
    """Render an EvaluationResult as a human-readable terminal table."""
    lines: list[str] = []
    if result.decisions:
        id_width = max(len("Rule"), *(len(d.rule.id) for d in result.decisions))
        verdict_width = max(len("Verdict"), *(len(d.verdict.value) for d in result.decisions))
        lines.append(f"{'Rule':<{id_width}}  {'Verdict':<{verdict_width}}  Evidence")
        for d in result.decisions:
            lines.append(
                f"{d.rule.id:<{id_width}}  {d.verdict.value:<{verdict_width}}  {_evidence_text(d)}"
            )
    else:
        lines.append("No ignore rules found.")

    lines.append("")
    status = "complete" if result.is_complete else "incomplete"
    lines.append(f"Evaluation: {status}")
    lines.append(f"Review candidates: {result.review_candidates}")
    lines.append(f"Exception reviews: {result.exception_reviews}")
    lines.append(f"Exit code: {result.exit_code}")
    lifecycle = [
        d
        for d in result.decisions
        if d.exception and (d.rule.expired_at or d.exception.ownership_status != "NOT_TRACKED")
    ]
    if lifecycle:
        lines.append("Exception lifecycle:")
        for d in lifecycle:
            review = d.exception
            if review is None:
                continue
            lines.append(
                f"{d.rule.id} (line {d.rule.location.line}): "
                f"expiry={review.expiry_status} ({d.rule.expired_at or '-'}); "
                f"owner={review.owner or '-'} ({review.ownership_status}); "
                f"review_by={review.review_by or '-'} ({review.review_status}); "
                f"flags={','.join(review.flags) or '-'}"
            )
    if result.coverage_issues:
        lines.append("Coverage issues:")
        lines.extend(result.coverage_issues)
    return "\n".join(terminal_text(line) for line in lines)
