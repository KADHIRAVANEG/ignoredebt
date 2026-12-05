"""CI-friendly Markdown report renderer."""

from __future__ import annotations

from ignoredebt.models import EvaluationResult, Verdict


def _escape_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(result: EvaluationResult) -> str:
    """Render an EvaluationResult as Markdown."""
    status = "complete" if result.is_complete else "incomplete"
    lines = [
        "## IgnoreDebt Review",
        "",
        f"- **Evaluation:** `{status}`",
        f"- **Review candidates:** `{result.review_candidates}`",
        f"- **Targets:** `{result.valid_target_count}/{result.target_count}` valid",
        "",
        "| Rule | Verdict | Evidence |",
        "|---|---|---|",
    ]
    for d in result.decisions:
        ev = (
            ", ".join(d.matched_targets)
            if d.verdict == Verdict.STILL_MATCHED
            else "; ".join(d.reasons) or "-"
        )
        lines.append(
            f"| `{_escape_md(d.rule.id)}` | `{d.verdict.value}` | {_escape_md(ev)} |"
        )
    return "\n".join(lines)
