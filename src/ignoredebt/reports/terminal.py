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
    lines.append(f"Exit code: {result.exit_code}")
    if result.coverage_issues:
        lines.append("Coverage issues:")
        lines.extend(result.coverage_issues)
    return "\n".join(terminal_text(line) for line in lines)
