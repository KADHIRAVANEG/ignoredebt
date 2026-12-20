"""SARIF 2.1.0 review report renderer."""

from __future__ import annotations

import json
from contextlib import suppress
from pathlib import Path
from typing import Any
from urllib.parse import quote

from ignoredebt.models import EvaluationResult, RuleDecision, Verdict

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

RULES = [
    {
        "id": "ID001",
        "shortDescription": {"text": "Ignore rule needs removal review"},
        "fullDescription": {
            "text": (
                "A rule had no match within complete declared scan coverage. "
                "Review it before removal; this is not a vulnerability finding."
            )
        },
        "properties": {"tags": ["maintenance", "review"]},
    },
    {
        "id": "ID002",
        "shortDescription": {"text": "Exception lifecycle needs review"},
        "fullDescription": {
            "text": (
                "Ownership, expiry, or review metadata needs maintainer attention; "
                "this is not a vulnerability finding."
            )
        },
        "properties": {"tags": ["maintenance", "review"]},
    },
    {
        "id": "ID003",
        "shortDescription": {"text": "Ignore rule could not be evaluated"},
        "fullDescription": {
            "text": "Incomplete or unsupported evidence prevents a removal recommendation."
        },
        "properties": {"tags": ["maintenance", "incomplete"]},
    },
]


def _location(decision: RuleDecision) -> list[dict[str, Any]]:
    source = decision.rule.location
    path = Path(source.file)
    if path.is_absolute():
        with suppress(ValueError):
            path = path.relative_to(Path.cwd())
    uri = path.as_uri() if path.is_absolute() else quote(path.as_posix(), safe="/")
    return [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {"startLine": source.line},
            }
        }
    ]


def _finding(decision: RuleDecision, rule_id: str, message: str) -> dict[str, Any]:
    return {
        "ruleId": rule_id,
        "level": "warning",
        "message": {"text": message},
        "locations": _location(decision),
        "properties": {"ignoredebtVerdict": decision.verdict.value, "findingType": "review_debt"},
    }


def _notification(message: str) -> dict[str, Any]:
    return {"level": "error", "message": {"text": message}}


def _document(
    results: list[dict[str, Any]], notifications: list[dict[str, Any]], properties: dict[str, Any]
) -> str:
    run = {
        "tool": {
            "driver": {
                "name": "IgnoreDebt",
                "informationUri": "https://github.com/KADHIRAVANEG/ignoredebt",
                "rules": RULES,
            }
        },
        "invocations": [
            {"executionSuccessful": not notifications, "toolExecutionNotifications": notifications}
        ],
        "results": results,
        "properties": properties,
    }
    return json.dumps({"$schema": SCHEMA, "version": "2.1.0", "runs": [run]}, indent=2)


def render_sarif(result: EvaluationResult) -> str:
    """Report review debt; suppress removal suggestions when coverage is incomplete."""
    findings: list[dict[str, Any]] = []
    for decision in result.decisions:
        if result.is_complete and decision.verdict == Verdict.UNMATCHED_IN_SCOPE:
            findings.append(
                _finding(
                    decision,
                    "ID001",
                    f"Ignore rule {decision.rule.id} has no match in complete declared scan "
                    "coverage; review before removal.",
                )
            )
        if decision.exception and decision.exception.flags:
            flags = ", ".join(decision.exception.flags)
            findings.append(
                _finding(
                    decision,
                    "ID002",
                    f"Ignore rule {decision.rule.id} has lifecycle review flags: {flags}.",
                )
            )
        if decision.verdict in (Verdict.INCOMPLETE, Verdict.UNSUPPORTED):
            reasons = ", ".join(decision.reasons) or decision.verdict.value
            findings.append(
                _finding(
                    decision,
                    "ID003",
                    f"Ignore rule {decision.rule.id} cannot receive a removal "
                    f"recommendation: {reasons}.",
                )
            )
    notifications = [_notification(issue) for issue in (*result.coverage_issues, *result.errors)]
    if not result.is_complete and not notifications:
        notifications.append(
            _notification("Evaluation incomplete; removal recommendations are suppressed.")
        )
    return _document(
        findings,
        notifications,
        {
            "evaluation": "complete" if result.is_complete else "incomplete",
            "exitCode": result.exit_code,
            "reviewCandidates": result.review_candidates,
            "evaluatedAt": result.evaluated_at,
        },
    )


def render_sarif_error(code: str) -> str:
    """Keep preflight failures machine-readable without leaking input contents."""
    return _document(
        [],
        [_notification(f"IgnoreDebt input error: {code}")],
        {"evaluation": "invalid", "exitCode": 2, "errorCode": code},
    )
