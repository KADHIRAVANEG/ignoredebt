"""Parser for .trivyignore.yaml using ruamel.yaml in safe mode."""

from __future__ import annotations

from pathlib import Path

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from ignoredebt.models import IgnoreRule, SourceLocation

_SUPPORTED_TOP_KEYS = {"vulnerabilities"}
_SUPPORTED_VULN_KEYS = {"id", "statement", "expired_at", "purls"}
_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB safety limit


class IgnoreParseError(ValueError):
    """Raised when .trivyignore.yaml cannot be safely parsed."""


def parse_ignore_file(path: Path) -> list[IgnoreRule]:
    """Parse a .trivyignore.yaml file into IgnoreRule objects."""
    if not path.is_file():
        raise IgnoreParseError(f"Ignore file not found: {path}")
    raw = path.read_bytes()
    if len(raw) > _MAX_BYTES:
        raise IgnoreParseError(f"Ignore file exceeds {_MAX_BYTES} bytes: {path}")

    yaml = YAML(typ="safe")
    try:
        data = yaml.load(raw.decode("utf-8"))
    except (YAMLError, UnicodeDecodeError) as exc:
        raise IgnoreParseError(f"Invalid YAML in {path}: {exc}") from exc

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

        purls_raw = entry.get("purls") or ()
        if not isinstance(purls_raw, (list, tuple)) or not all(
            isinstance(p, str) for p in purls_raw
        ):
            reasons.append("invalid purls field")
            purls: tuple[str, ...] = ()
        else:
            purls = tuple(purls_raw)

        statement = entry.get("statement")
        expired_at = entry.get("expired_at")
        rules.append(
            IgnoreRule(
                id=rule_id,
                location=SourceLocation(file=str(path), line=idx),
                statement=str(statement) if statement is not None else None,
                expired_at=str(expired_at) if expired_at is not None else None,
                purls=purls,
                unsupported_reasons=tuple(reasons),
            )
        )

    for section in unsupported_sections:
        rules.append(
            IgnoreRule(
                id=f"<{section}>",
                location=SourceLocation(file=str(path), line=0),
                unsupported_reasons=(f"unsupported ignore section: {section}",),
            )
        )

    return rules
