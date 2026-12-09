"""Parser for .trivyignore.yaml using ruamel.yaml in safe mode."""

from __future__ import annotations

from pathlib import Path

from ignoredebt.exceptions import parse_date
from ignoredebt.inputs import InputError, load_yaml_bytes, read_bytes
from ignoredebt.models import IgnoreRule, SourceLocation
from ignoredebt.scopes import ScopeError, parse_purl, validate_path_pattern

_SUPPORTED_TOP_KEYS = {"vulnerabilities"}
_SUPPORTED_VULN_KEYS = {"id", "statement", "expired_at", "purls", "paths"}
_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB safety limit


class IgnoreParseError(ValueError):
    """Raised when .trivyignore.yaml cannot be safely parsed."""


def parse_ignore_file(path: Path) -> list[IgnoreRule]:
    """Parse a .trivyignore.yaml file into IgnoreRule objects."""
    try:
        return parse_ignore_bytes(read_bytes(path, _MAX_BYTES), path)
    except InputError as exc:
        raise IgnoreParseError(str(exc)) from exc


def parse_ignore_bytes(raw: bytes, path: Path) -> list[IgnoreRule]:
    """Parse an immutable source snapshot, preserving existing file diagnostics."""
    try:
        data, node = load_yaml_bytes(raw, _MAX_BYTES)
    except InputError as exc:
        raise IgnoreParseError(str(exc)) from exc
    rule_lines: list[int] = []
    if node is not None and isinstance(node.value, list):
        for key_node, value_node in node.value:
            if key_node.value == "vulnerabilities" and value_node.tag.endswith(":seq"):
                rule_lines = [child.start_mark.line + 1 for child in value_node.value]

    if data is None:
        return []
    if not isinstance(data, dict):
        raise IgnoreParseError(f"Expected mapping at root of {path}")

    unsupported_sections = [k for k in data if k not in _SUPPORTED_TOP_KEYS]
    rules: list[IgnoreRule] = []

    vulns = data.get("vulnerabilities", [])
    if vulns is None:
        vulns = []
    if not isinstance(vulns, list):
        raise IgnoreParseError(f"'vulnerabilities' must be a list in {path}")

    for idx, entry in enumerate(vulns, start=1):
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            raise IgnoreParseError(f"Invalid vulnerability rule at index {idx - 1} in {path}")

        rule_id = entry["id"].strip()
        if not rule_id:
            raise IgnoreParseError(f"Empty vulnerability id at index {idx - 1} in {path}")

        reasons: list[str] = []
        for key in entry:
            if key not in _SUPPORTED_VULN_KEYS:
                reasons.append(f"unsupported rule field: {key}")

        scopes: dict[str, tuple[str, ...]] = {}
        for field, validator in (("purls", parse_purl), ("paths", validate_path_pattern)):
            values = entry.get(field, [])
            if values is None:
                values = []
            if (
                not isinstance(values, list)
                or len(values) > 64
                or not all(isinstance(value, str) for value in values)
            ):
                reasons.append(f"invalid {field} field")
                scopes[field] = ()
                continue
            try:
                for value in values:
                    validator(value)
            except ScopeError:
                reasons.append(f"unsupported or invalid {field} scope")
            scopes[field] = tuple(values)

        expired_at = None
        if "expired_at" in entry:
            try:
                expired_at = parse_date(entry["expired_at"])
            except ValueError as exc:
                raise IgnoreParseError("Invalid expired_at calendar date") from exc
        statement = entry.get("statement")
        rules.append(
            IgnoreRule(
                id=rule_id,
                location=SourceLocation(file=path.name, line=rule_lines[idx - 1]),
                statement=str(statement) if statement is not None else None,
                expired_at=expired_at,
                purls=scopes["purls"],
                paths=scopes["paths"],
                unsupported_reasons=tuple(reasons),
            )
        )

    for section in unsupported_sections:
        rules.append(
            IgnoreRule(
                id=f"<{section}>",
                location=SourceLocation(file=path.name, line=0),
                unsupported_reasons=(f"unsupported ignore section: {section}",),
            )
        )

    return rules
