"""Independent matching, strict expiry boundaries, and scoped metadata identity."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from ignoredebt.exceptions import (
    ExceptionMetadataError,
    Ownership,
    is_past,
    parse_date,
    parse_ownership,
    rule_key,
)
from ignoredebt.matcher import evaluate_rules
from ignoredebt.models import Finding, IgnoreRule, SourceLocation, TargetCoverage, Verdict
from ignoredebt.parsers.ignore_yaml import IgnoreParseError, parse_ignore_file

NOW = datetime(2026, 12, 9, 12, tzinfo=UTC)
RULE = IgnoreRule("DEMO", SourceLocation("ignore.yaml", 2))
COVERAGE = [TargetCoverage("web", True, findings=(Finding("DEMO", "web"),))]


@pytest.mark.parametrize("value", ["2026-12-09", date(2026, 12, 9)])
def test_date_only_profile(value: object) -> None:
    assert parse_date(value) == "2026-12-09"


@pytest.mark.parametrize(
    "raw",
    ["2026-02-30", "2026-2-01", "today", "2026-12-09T00:00:00Z", "", None, True, 123, "0001-01-01"],
)
def test_bad_expiry_is_not_silently_ignored(tmp_path: Path, raw: object) -> None:
    path = tmp_path / "ignore.yaml"
    path.write_text(json.dumps({"vulnerabilities": [{"id": "DEMO", "expired_at": raw}]}))
    with pytest.raises(IgnoreParseError, match="expired_at"):
        parse_ignore_file(path)


def test_unquoted_yaml_date_is_supported(tmp_path: Path) -> None:
    path = tmp_path / "ignore.yaml"
    path.write_text("vulnerabilities:\n  - id: DEMO\n    expired_at: 2026-12-09\n")
    assert parse_ignore_file(path)[0].expired_at == "2026-12-09"


@pytest.mark.parametrize(
    "clock,expired",
    [
        ("2026-12-08T23:59:59.999999+00:00", False),
        ("2026-12-09T00:00:00+00:00", False),
        ("2026-12-09T00:00:00.000001+00:00", True),
        ("2026-12-09T05:30:00+05:30", False),
        ("2026-12-09T05:30:01+05:30", True),
    ],
)
def test_trivy_strict_midnight_boundary(clock: str, expired: bool) -> None:
    assert is_past("2026-12-09", datetime.fromisoformat(clock)) is expired


def test_naive_clock_is_rejected() -> None:
    with pytest.raises(ValueError, match="timezone"):
        evaluate_rules([RULE], COVERAGE, now=datetime(2026, 12, 9))


def test_expired_does_not_mean_unmatched_or_fixed() -> None:
    result = evaluate_rules([replace(RULE, expired_at="2026-12-09")], COVERAGE, now=NOW)
    decision = result.decisions[0]
    assert decision.verdict == Verdict.STILL_MATCHED
    assert decision.exception.expiry_status == "EXPIRED"
    assert decision.exception.flags == ("EXPIRED_EXCEPTION",)
    assert result.review_candidates == 0
    assert result.exception_reviews == 1 and result.exit_code == 1


def test_future_expiry_has_no_review_flag() -> None:
    result = evaluate_rules([replace(RULE, expired_at="2026-12-10")], COVERAGE, now=NOW)
    assert result.decisions[0].exception.expiry_status == "ACTIVE"
    assert result.exit_code == 0


def test_missing_evidence_takes_precedence_over_expiry() -> None:
    result = evaluate_rules(
        [replace(RULE, expired_at="2026-12-08")],
        [TargetCoverage("web", False, issues=("missing scan",))],
        now=NOW,
    )
    assert result.decisions[0].verdict == Verdict.INCOMPLETE
    assert result.exception_reviews == 1
    assert result.exit_code == 2 and result.review_candidates == 0


def test_scope_identity_survives_comments_renewal_and_reordering() -> None:
    rule = replace(
        RULE, purls=("pkg:npm/foo?arch=a&distro=b", "pkg:npm/bar"), paths=("app/**", "lib/**")
    )
    same = replace(
        rule,
        location=SourceLocation("elsewhere.yaml", 50),
        statement="new reason",
        expired_at="2026-12-31",
        purls=("pkg:npm/bar", "pkg:npm/foo?distro=b&arch=a"),
        paths=("lib/**", "app/**", "lib/**"),
    )
    assert rule_key(rule) == rule_key(same)
    assert rule_key(rule) != rule_key(replace(rule, paths=("different/**",)))
    assert rule_key(rule) != rule_key(replace(rule, id="OTHER"))


def test_optional_ownership_does_not_change_old_runs() -> None:
    result = evaluate_rules([RULE], COVERAGE, now=NOW)
    assert result.decisions[0].exception.ownership_status == "NOT_TRACKED"
    assert result.exit_code == 0
    tracked = evaluate_rules([RULE], COVERAGE, now=NOW, ownership={})
    assert tracked.decisions[0].exception.flags == ("MISSING_OWNER",)
    assert tracked.exit_code == 1


def test_overdue_owned_exception_retains_matching_verdict() -> None:
    result = evaluate_rules(
        [RULE],
        COVERAGE,
        now=NOW,
        ownership={rule_key(RULE): Ownership("@acme/security", "2026-12-08", "accepted", "SEC-1")},
    )
    review = result.decisions[0].exception
    assert result.decisions[0].verdict == Verdict.STILL_MATCHED
    assert review.owner == "@acme/security"
    assert review.review_status == "OVERDUE" and review.flags == ("OVERDUE_REVIEW",)
    assert result.exit_code == 1


def test_multiple_lifecycle_flags_count_one_exception() -> None:
    result = evaluate_rules(
        [replace(RULE, expired_at="2026-12-08")], COVERAGE, now=NOW, ownership={}
    )
    assert result.decisions[0].exception.flags == ("EXPIRED_EXCEPTION", "MISSING_OWNER")
    assert result.exception_reviews == 1


def metadata(tmp_path: Path, entries: object, **root: object) -> Path:
    path = tmp_path / "exceptions.yaml"
    path.write_text(json.dumps({"schema_version": 1, "exceptions": entries, **root}))
    return path


def test_parse_owned_deadline_and_annotations(tmp_path: Path) -> None:
    entry = {
        "rule_key": rule_key(RULE),
        "owner": "platform-team",
        "review_by": "2026-12-31",
        "reason": "temporary acceptance",
        "ticket": "SEC-123",
    }
    result = parse_ownership(metadata(tmp_path, [entry]), [RULE])
    assert result[rule_key(RULE)] == Ownership(
        "platform-team", "2026-12-31", "temporary acceptance", "SEC-123"
    )


@pytest.mark.parametrize(
    "change",
    [
        "owner-empty",
        "owner-control",
        "orphan",
        "unknown-field",
        "bad-deadline",
        "duplicate-key",
        "ambiguous-rule",
        "wrong-schema",
        "bad-collection",
    ],
)
def test_invalid_metadata_fails_closed(tmp_path: Path, change: str) -> None:
    entry = {"rule_key": rule_key(RULE), "owner": "team"}
    entries = [entry]
    rules = [RULE]
    extra = {}
    if change == "owner-empty":
        entry["owner"] = ""
    elif change == "owner-control":
        entry["owner"] = "PRIVATE_CANARY\n"
    elif change == "orphan":
        entry["rule_key"] = "sha256:" + "f" * 64
    elif change == "unknown-field":
        entry["unexpected"] = "PRIVATE_CANARY"
    elif change == "bad-deadline":
        entry["review_by"] = "PRIVATE_CANARY"
    elif change == "duplicate-key":
        entries.append(entry.copy())
    elif change == "ambiguous-rule":
        rules.append(replace(RULE, location=SourceLocation("ignore.yaml", 9)))
    elif change == "wrong-schema":
        extra["schema_version"] = True
    else:
        entries = {}
    with pytest.raises(ExceptionMetadataError) as caught:
        parse_ownership(metadata(tmp_path, entries, **extra), rules)
    assert "PRIVATE_CANARY" not in str(caught.value)


def test_duplicate_advisory_scopes_can_have_different_owners(tmp_path: Path) -> None:
    rules = [replace(RULE, paths=("web/**",)), replace(RULE, paths=("worker/**",))]
    entries = [
        {"rule_key": rule_key(rule), "owner": owner}
        for rule, owner in zip(rules, ["web-team", "worker-team"], strict=True)
    ]
    parsed = parse_ownership(metadata(tmp_path, entries), rules)
    assert parsed[rule_key(rules[0])].owner == "web-team"
    assert parsed[rule_key(rules[1])].owner == "worker-team"


@pytest.mark.parametrize(
    "raw",
    [
        "schema_version: 1\nexceptions: []\nexceptions: []\n",
        "schema_version: 1\nexceptions: &x [*x]\n",
        "schema_version: 1\nexceptions: !!python/object/apply:os.system [echo]\n",
    ],
)
def test_unsafe_sidecar_yaml_is_rejected(tmp_path: Path, raw: str) -> None:
    path = tmp_path / "exceptions.yaml"
    path.write_text(raw)
    with pytest.raises(ExceptionMetadataError):
        parse_ownership(path, [RULE])


def test_missing_sidecar_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(ExceptionMetadataError):
        parse_ownership(tmp_path / "missing.yaml", [RULE])


def test_review_deadline_uses_same_explicit_utc_boundary() -> None:
    metadata = {rule_key(RULE): Ownership("team", "2026-12-09")}
    at = datetime(2026, 12, 9, tzinfo=UTC)
    result = evaluate_rules([RULE], COVERAGE, now=at, ownership=metadata)
    assert result.decisions[0].exception.review_status == "SCHEDULED"
    assert result.exit_code == 0
    later = evaluate_rules([RULE], COVERAGE, now=at.replace(microsecond=1), ownership=metadata)
    assert later.decisions[0].exception.review_status == "OVERDUE"
    assert later.exit_code == 1
