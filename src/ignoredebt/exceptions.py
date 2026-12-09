"""Expiry and optional ownership governance, separate from finding matching."""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime
from pathlib import Path

from ignoredebt.inputs import InputError, load_yaml
from ignoredebt.models import IgnoreRule
from ignoredebt.scopes import ScopeError, parse_purl


class ExceptionMetadataError(ValueError):
    """Exception metadata is invalid, ambiguous, or stale for the current rules."""


def parse_date(value: object) -> str:
    """Only ISO calendar dates, including safe-YAML date scalars, are supported."""
    if type(value) is date:
        value = value.isoformat()
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ValueError("Expected a calendar date in YYYY-MM-DD form")
    parsed = date.fromisoformat(value)
    if parsed.year == 1:
        raise ValueError("Year-one zero-date sentinel is unsupported")
    return parsed.isoformat()


def is_past(value: str, now: datetime) -> bool:
    """Trivy prunes date-only expiry strictly after midnight UTC, not at equality."""
    if now.tzinfo is None:
        raise ValueError("Review clock requires an explicit timezone")
    midnight = datetime.combine(date.fromisoformat(value), datetime.min.time(), tzinfo=UTC)
    return midnight < now


def rule_key(rule: IgnoreRule) -> str:
    """Stable scoped identity; renewal, comments, and source lines do not change it."""
    normalized = []
    for value in rule.purls:
        try:
            normalized.append(json.dumps(asdict(parse_purl(value)), sort_keys=True))
        except ScopeError:
            normalized.append(value)
    payload = {"id": rule.id, "purls": sorted(set(normalized)), "paths": sorted(set(rule.paths))}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "sha256:" + hashlib.sha256(raw.encode()).hexdigest()


@dataclass(frozen=True)
class Ownership:
    owner: str
    review_by: str | None = None
    reason: str | None = None
    ticket: str | None = None


def parse_ownership(path: Path, rules: list[IgnoreRule]) -> dict[str, Ownership]:
    try:
        data, _ = load_yaml(path, 1024 * 1024)
    except InputError as exc:
        raise ExceptionMetadataError("Invalid exception metadata input") from exc
    if not isinstance(data, dict) or set(data) != {"schema_version", "exceptions"}:
        raise ExceptionMetadataError("Invalid exception metadata schema")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ExceptionMetadataError("Unsupported exception metadata schema")
    entries = data["exceptions"]
    if not isinstance(entries, list) or len(entries) > 10000:
        raise ExceptionMetadataError("Invalid exception entry collection")
    keys = Counter(rule_key(rule) for rule in rules)
    result: dict[str, Ownership] = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) - {
            "rule_key",
            "owner",
            "review_by",
            "reason",
            "ticket",
        }:
            raise ExceptionMetadataError("Unknown exception metadata field")
        key, owner = entry.get("rule_key"), entry.get("owner")
        if not isinstance(key, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", key):
            raise ExceptionMetadataError("Invalid rule key")
        if keys[key] != 1 or key in result:
            raise ExceptionMetadataError("Orphaned, ambiguous, or duplicate rule key")
        if not isinstance(owner, str) or not re.fullmatch(
            r"[@A-Za-z0-9][@A-Za-z0-9._/+\-]{0,127}", owner
        ):
            raise ExceptionMetadataError("Owner must be a nonempty team/user slug")
        review_by = None
        if "review_by" in entry:
            try:
                review_by = parse_date(entry["review_by"])
            except ValueError as exc:
                raise ExceptionMetadataError("Invalid review deadline") from exc
        for field in ("reason", "ticket"):
            value = entry.get(field)
            if value is not None and (
                not isinstance(value, str)
                or not value.strip()
                or len(value) > 1024
                or not value.isprintable()
            ):
                raise ExceptionMetadataError("Invalid exception annotation")
        result[key] = Ownership(owner, review_by, entry.get("reason"), entry.get("ticket"))
    return result
