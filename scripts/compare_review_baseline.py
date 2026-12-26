"""Compare complete review snapshots with an explicit, compatible coverage basis."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from ignoredebt.inputs import InputError, load_json
from ignoredebt.reports.safety import terminal_text

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_MAX_INPUT = 2 * 1024 * 1024
_ALLOWED_VERDICTS = {"STILL_MATCHED", "UNMATCHED_IN_SCOPE"}


class SnapshotError(ValueError):
    """Invalid comparison input."""


def _snapshot(path: Path) -> tuple[dict[str, Any], dict[str, dict[str, str]], bool]:
    data = load_json(path, _MAX_INPUT)
    if not isinstance(data, dict) or set(data) != {"schema_version", "review", "basis"}:
        raise SnapshotError("invalid_envelope")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise SnapshotError("invalid_envelope_version")
    review, basis = data["review"], data["basis"]
    if not isinstance(review, dict) or not isinstance(basis, dict):
        raise SnapshotError("invalid_section")
    if type(review.get("schema_version")) is not int or review["schema_version"] != 2:
        raise SnapshotError("invalid_review_version")
    if set(basis) != {"max_scan_age_hours", "targets"}:
        raise SnapshotError("invalid_basis")
    age, targets = basis["max_scan_age_hours"], basis["targets"]
    if type(age) is not int or not 0 < age <= 87600:
        raise SnapshotError("invalid_policy")
    if not isinstance(targets, list) or not 0 < len(targets) <= 256:
        raise SnapshotError("invalid_targets")
    names: set[str] = set()
    for target in targets:
        if not isinstance(target, dict) or set(target) != {
            "name",
            "platform",
            "image_digest",
            "scanner_version",
            "db_digest",
            "report_format",
            "filtered_or_suppressed",
        }:
            raise SnapshotError("invalid_target_basis")
        name = target["name"]
        if not isinstance(name, str) or not name or name in names:
            raise SnapshotError("invalid_target_names")
        names.add(name)
        if target["platform"] not in ("linux/amd64", "linux/arm64"):
            raise SnapshotError("invalid_platform")
        if not all(
            isinstance(target[field], str) and _DIGEST.fullmatch(target[field])
            for field in ("image_digest", "db_digest")
        ):
            raise SnapshotError("invalid_digest")
        if (
            not isinstance(target["scanner_version"], str)
            or not target["scanner_version"]
            or target["report_format"] != "json"
            or target["filtered_or_suppressed"] is not False
        ):
            raise SnapshotError("invalid_producer_basis")
    coverage = review.get("targets")
    decisions = review.get("decisions")
    if (
        not isinstance(coverage, dict)
        or not isinstance(decisions, list)
        or len(decisions) > 4096
        or type(coverage.get("total")) is not int
        or type(coverage.get("valid")) is not int
        or not isinstance(coverage.get("coverage_issues"), list)
        or type(review.get("review_candidates")) is not int
        or type(review.get("exit_code")) is not int
    ):
        raise SnapshotError("invalid_review")
    complete = (
        review.get("evaluation") == "complete"
        and review["exit_code"] in (0, 1)
        and coverage["valid"] == coverage["total"] == len(targets)
        and not coverage["coverage_issues"]
    )
    indexed: dict[str, dict[str, str]] = {}
    unmatched = 0
    for decision in decisions:
        if not isinstance(decision, dict):
            raise SnapshotError("invalid_decision")
        source, exception = decision.get("source"), decision.get("exception")
        if not isinstance(source, dict) or not isinstance(exception, dict):
            raise SnapshotError("invalid_decision_identity")
        rule_id, key = decision.get("id"), exception.get("rule_key")
        file, line = source.get("file"), source.get("line")
        verdict = decision.get("verdict")
        if (
            not isinstance(rule_id, str)
            or not rule_id
            or not isinstance(key, str)
            or not _DIGEST.fullmatch(key)
            or not isinstance(file, str)
            or not file
            or type(line) is not int
            or line < 1
            or not isinstance(verdict, str)
        ):
            raise SnapshotError("invalid_decision_identity")
        identity = json.dumps([key, file, line, rule_id], separators=(",", ":"))
        if identity in indexed:
            raise SnapshotError("duplicate_rule_identity")
        indexed[identity] = {"id": rule_id, "file": file, "line": str(line), "verdict": verdict}
        unmatched += verdict == "UNMATCHED_IN_SCOPE"
        if verdict not in _ALLOWED_VERDICTS:
            complete = False
    if complete and (
        review["review_candidates"] != unmatched or (unmatched > 0 and review["exit_code"] != 1)
    ):
        raise SnapshotError("invalid_candidate_count")
    if review["review_candidates"] < 0:
        raise SnapshotError("invalid_candidate_count")
    basis_map = {target["name"]: target for target in targets}
    return {"policy": age, "targets": basis_map}, indexed, complete


def _basis_issues(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    issues: list[str] = []
    if before["policy"] != after["policy"]:
        issues.append("policy_changed")
    old_targets, new_targets = before["targets"], after["targets"]
    if set(old_targets) != set(new_targets):
        issues.append("target_set_changed")
    fields = (
        "platform",
        "image_digest",
        "scanner_version",
        "db_digest",
        "report_format",
        "filtered_or_suppressed",
    )
    for name in sorted(set(old_targets) & set(new_targets)):
        for field in fields:
            if old_targets[name][field] != new_targets[name][field]:
                issues.append(f"{name}:{field}_changed")
    return issues


def compare(baseline: Path, current: Path) -> dict[str, Any]:
    issues: list[str] = []
    snapshots: list[tuple[dict[str, Any], dict[str, dict[str, str]], bool] | None] = []
    for label, path in (("baseline", baseline), ("current", current)):
        try:
            snapshots.append(_snapshot(path))
        except (InputError, SnapshotError, OSError) as exc:
            issue = str(exc) if isinstance(exc, SnapshotError) else "unreadable_or_invalid"
            issues.append(f"{label}:{issue}")
            snapshots.append(None)
    if issues:
        return {"schema_version": 1, "status": "blocked", "issues": issues, "changes": []}
    old, new = snapshots
    assert old is not None and new is not None
    if not old[2]:
        issues.append("baseline:incomplete")
    if not new[2]:
        issues.append("current:incomplete")
    issues.extend(_basis_issues(old[0], new[0]))
    if issues:
        return {"schema_version": 1, "status": "blocked", "issues": issues, "changes": []}
    changes = []
    for identity in sorted(set(old[1]) | set(new[1])):
        previous, latest = old[1].get(identity), new[1].get(identity)
        before = previous["verdict"] if previous else None
        after = latest["verdict"] if latest else None
        if latest is None:
            kind = "rule_removed_from_current"
        elif after == "UNMATCHED_IN_SCOPE":
            kind = (
                "unchanged_unmatched_review_signal"
                if before == after
                else "new_unmatched_review_signal"
            )
        elif before == "UNMATCHED_IN_SCOPE":
            kind = "resolved_review_signal"
        elif previous is None:
            kind = "added_still_matched"
        else:
            kind = "unchanged_still_matched"
        row = latest if latest is not None else previous
        assert row is not None
        changes.append(
            {
                "rule_key": json.loads(identity)[0],
                "id": row["id"],
                "source": {"file": row["file"], "line": int(row["line"])},
                "before": before,
                "after": after,
                "change": kind,
            }
        )
    return {"schema_version": 1, "status": "comparable", "issues": [], "changes": changes}


def render_terminal(result: dict[str, Any]) -> str:
    """Show review signals without interpreting controls from caller-supplied snapshots."""
    lines = ["IgnoreDebt baseline comparison (local prototype)", f"Status: {result['status']}"]
    if result["status"] == "blocked":
        lines.append("No comparison is available; repair the input or coverage basis.")
        lines.extend(f"Issue: {issue}" for issue in result["issues"])
    else:
        lines.append(f"Changes: {len(result['changes'])}")
        for change in result["changes"]:
            source = change["source"]
            lines.append(
                f"{change['change']}: {change['id']} at {source['file']}:{source['line']} "
                f"({change['before'] or '-'} -> {change['after'] or '-'})"
            )
    return "\n".join(terminal_text(line) for line in lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--current", required=True, type=Path)
    parser.add_argument("--format", choices=("json", "terminal"), default="json")
    args = parser.parse_args()
    result = compare(args.baseline, args.current)
    print(json.dumps(result, indent=2) if args.format == "json" else render_terminal(result))
    raise SystemExit(0 if result["status"] == "comparable" else 2)


if __name__ == "__main__":
    main()
