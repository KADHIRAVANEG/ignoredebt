"""Unit tests for rule matching and report rendering."""

from __future__ import annotations

from ignoredebt.matcher import evaluate_rules
from ignoredebt.models import (
    Finding,
    IgnoreRule,
    SourceLocation,
    TargetCoverage,
    Verdict,
)
from ignoredebt.reports.markdown import render_markdown


def test_purls_scoped_matching_and_duplicate_ids() -> None:
    loc1 = SourceLocation(file=".trivyignore.yaml", line=1)
    loc2 = SourceLocation(file=".trivyignore.yaml", line=2)
    rules = [
        IgnoreRule(id="CVE-2026-0001", location=loc1, purls=("pkg:apk/alpine/foo@1.0",)),
        IgnoreRule(id="CVE-2026-0001", location=loc2, purls=("pkg:apk/alpine/bar@2.0",)),
    ]
    cov = [
        TargetCoverage(
            target_name="web",
            valid=True,
            findings=(
                Finding(
                    vulnerability_id="CVE-2026-0001",
                    target_name="web",
                    pkg_purl="pkg:apk/alpine/foo@1.0",
                ),
            ),
        )
    ]
    result = evaluate_rules(rules, cov)
    assert result.is_complete
    assert result.decisions[0].verdict == Verdict.STILL_MATCHED
    assert result.decisions[1].verdict == Verdict.UNMATCHED_IN_SCOPE
    assert result.review_candidates == 1
    assert result.exit_code == 1


def test_markdown_escapes_pipes_and_newlines() -> None:
    rule = IgnoreRule(id="CVE-2026|PIPE", location=SourceLocation(file=".trivyignore.yaml", line=1))
    cov = [TargetCoverage(target_name="web", valid=False, issues=("bad|issue\nline2",))]
    result = evaluate_rules([rule], cov)
    md = render_markdown(result)
    assert "CVE-2026\\|PIPE" in md
    assert "bad\\|issue line2" in md
