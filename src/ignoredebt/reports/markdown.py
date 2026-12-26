"""CI-friendly Markdown report renderer."""

from __future__ import annotations

from ignoredebt.models import EvaluationResult, Verdict
from ignoredebt.reports.safety import markdown_text


def _escape_md(text: str) -> str:
    return markdown_text(text.replace("\n", " "))


def render_markdown(result: EvaluationResult) -> str:
    """Render an EvaluationResult as Markdown."""
    status = "complete" if result.is_complete else "incomplete"
    lines = [
        "## IgnoreDebt Review",
        "",
        f"- **Evaluation:** `{status}`",
        f"- **Review candidates:** `{result.review_candidates}`",
        f"- **Exception reviews:** `{result.exception_reviews}`",
        f"- **Targets:** `{result.valid_target_count}/{result.target_count}` valid",
        "",
        "| Rule | Source | Verdict | Evidence |",
        "|---|---|---|---|",
    ]
    for d in result.decisions:
        ev = (
            ", ".join(d.matched_targets)
            if d.verdict == Verdict.STILL_MATCHED
            else "; ".join(d.reasons) or "-"
        )
        source = f"{d.rule.location.file}:{d.rule.location.line}"
        lines.append(
            f"| `{_escape_md(d.rule.id)}` | `{_escape_md(source)}` | "
            f"`{d.verdict.value}` | {_escape_md(ev)} |"
        )
    lifecycle = [
        d
        for d in result.decisions
        if d.exception and (d.rule.expired_at or d.exception.ownership_status != "NOT_TRACKED")
    ]
    if lifecycle:
        lines.extend(
            [
                "",
                "### Exception lifecycle",
                "",
                "| Rule / line | Expiry | Owner | Review deadline | Flags |",
                "|---|---|---|---|---|",
            ]
        )
        for d in lifecycle:
            review = d.exception
            if review is None:
                continue
            cells = [
                f"{d.rule.id} / {d.rule.location.line}",
                f"{review.expiry_status}: {d.rule.expired_at or '-'}",
                f"{review.owner or '-'} ({review.ownership_status})",
                f"{review.review_by or '-'} ({review.review_status})",
                ", ".join(review.flags) or "-",
            ]
            lines.append("| " + " | ".join(_escape_md(cell) for cell in cells) + " |")
    if result.coverage_issues:
        lines.extend(["", "### Coverage issues", ""])
        lines.extend(f"- {_escape_md(issue)}" for issue in result.coverage_issues)
    return "\n".join(lines)
