"""Core domain models for IgnoreDebt."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path


class Verdict(StrEnum):
    """Outcome verdict for a single ignore rule."""

    STILL_MATCHED = "STILL_MATCHED"
    UNMATCHED_IN_SCOPE = "UNMATCHED_IN_SCOPE"
    INCOMPLETE = "INCOMPLETE"
    UNSUPPORTED = "UNSUPPORTED"


@dataclass(frozen=True)
class SourceLocation:
    """Location of a rule in the ignore file."""

    file: str
    line: int


@dataclass(frozen=True)
class IgnoreRule:
    """A parsed vulnerability rule from .trivyignore.yaml."""

    id: str
    location: SourceLocation
    statement: str | None = None
    expired_at: str | None = None
    purls: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    unsupported_reasons: tuple[str, ...] = ()

    @property
    def is_supported(self) -> bool:
        return len(self.unsupported_reasons) == 0


@dataclass(frozen=True)
class TargetSpec:
    """A declared target in targets.yaml."""

    name: str
    image_digest: str
    report: Path
    metadata: Path
    platform: str | None = None


@dataclass(frozen=True)
class Manifest:
    """Parsed target manifest."""

    schema_version: int
    max_scan_age_hours: int
    targets: tuple[TargetSpec, ...]


@dataclass(frozen=True)
class ScanEvidence:
    """Producer metadata for a single scan report."""

    image_digest: str
    platform: str
    report_digest: str
    completed_at: datetime
    status: str
    scanner_version: str
    report_format: str
    db_digest: str
    filtered_or_suppressed: bool = False


@dataclass(frozen=True)
class Finding:
    """A normalized vulnerability finding from a Trivy JSON report."""

    vulnerability_id: str
    target_name: str
    pkg_name: str | None = None
    pkg_purl: str | None = None
    artifact_target: str | None = None
    pkg_path: str | None = None


@dataclass(frozen=True)
class TargetCoverage:
    """Validation result for a single declared target."""

    target_name: str
    valid: bool
    issues: tuple[str, ...] = ()
    findings: tuple[Finding, ...] = ()
    report_file: str | None = None


@dataclass(frozen=True)
class ExceptionReview:
    """Lifecycle review never replaces the finding verdict."""

    rule_key: str
    expiry_status: str
    ownership_status: str
    review_status: str
    owner: str | None = None
    review_by: str | None = None
    reason: str | None = None
    ticket: str | None = None
    flags: tuple[str, ...] = ()


@dataclass(frozen=True)
class RuleDecision:
    """Evaluation decision for a single ignore rule."""

    rule: IgnoreRule
    verdict: Verdict
    matched_targets: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    exception: ExceptionReview | None = None


@dataclass(frozen=True)
class EvaluationResult:
    """Overall evaluation result across all rules and targets."""

    decisions: tuple[RuleDecision, ...]
    coverage_issues: tuple[str, ...] = ()
    target_count: int = 0
    valid_target_count: int = 0
    unsupported_rule_count: int = 0
    errors: tuple[str, ...] = field(default_factory=tuple)
    evaluated_at: str | None = None

    @property
    def is_complete(self) -> bool:
        return (
            len(self.coverage_issues) == 0
            and self.unsupported_rule_count == 0
            and len(self.errors) == 0
            and all(d.verdict != Verdict.INCOMPLETE for d in self.decisions)
        )

    @property
    def review_candidates(self) -> int:
        if not self.is_complete:
            return 0
        return sum(1 for d in self.decisions if d.verdict == Verdict.UNMATCHED_IN_SCOPE)

    @property
    def exception_reviews(self) -> int:
        return sum(bool(d.exception and d.exception.flags) for d in self.decisions)

    @property
    def exit_code(self) -> int:
        if not self.is_complete:
            return 2
        if self.review_candidates > 0 or self.exception_reviews > 0:
            return 1
        return 0
