"""Deterministic JSON report renderer."""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any

from ignoredebt.models import EvaluationResult


def render_json(result: EvaluationResult) -> str:
    """Render an EvaluationResult as versioned, deterministic JSON."""
    payload: dict[str, Any] = {
        "schema_version": 2,
        "evaluated_at": result.evaluated_at,
        "evaluation": "complete" if result.is_complete else "incomplete",
        "exit_code": result.exit_code,
        "review_candidates": result.review_candidates,
        "exception_reviews": result.exception_reviews,
        "targets": {
            "total": result.target_count,
            "valid": result.valid_target_count,
            "coverage_issues": list(result.coverage_issues),
        },
        "decisions": [
            {
                "id": d.rule.id,
                "verdict": d.verdict.value,
                "matched_targets": list(d.matched_targets),
                "reasons": list(d.reasons),
                "expired_at": d.rule.expired_at,
                "exception": asdict(d.exception) if d.exception else None,
                "source": {
                    "file": d.rule.location.file,
                    "line": d.rule.location.line,
                },
            }
            for d in result.decisions
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=False)
