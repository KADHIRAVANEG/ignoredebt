"""Bounded data-only input readers with value-free diagnostics."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError
from ruamel.yaml.events import AliasEvent, CollectionEndEvent, CollectionStartEvent


class InputError(ValueError):
    """An input is unreadable, ambiguous, or outside resource bounds."""


def read_bytes(path: Path, limit: int) -> bytes:
    try:
        with path.open("rb") as stream:
            raw = stream.read(limit + 1)
    except OSError as exc:
        raise InputError("Input file is missing or unreadable") from exc
    if len(raw) > limit:
        raise InputError("Input exceeds size limit")
    return raw


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InputError("Duplicate JSON key")
        result[key] = value
    return result


def _constant(value: str) -> None:
    raise InputError("Non-finite JSON value")


def load_json(path: Path, limit: int = 50 * 1024 * 1024) -> Any:
    try:
        return json.loads(
            read_bytes(path, limit), object_pairs_hook=_object, parse_constant=_constant
        )
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise InputError("Invalid or ambiguous JSON input") from exc


def load_yaml(path: Path, limit: int) -> tuple[Any, Any]:
    return load_yaml_bytes(read_bytes(path, limit), limit)


def load_yaml_bytes(raw: bytes, limit: int) -> tuple[Any, Any]:
    """Validate and parse the exact bytes being evaluated or proposed for review."""
    if len(raw) > limit:
        raise InputError("Input exceeds size limit")
    parser = YAML(typ="safe")
    depth = 0
    try:
        for event in parser.parse(raw):
            if isinstance(event, AliasEvent):
                raise InputError("YAML aliases are unsupported")
            if isinstance(event, CollectionStartEvent):
                depth += 1
                if depth > 32:
                    raise InputError("YAML nesting exceeds limit")
            elif isinstance(event, CollectionEndEvent):
                depth -= 1
        return parser.load(raw), parser.compose(raw)
    except (YAMLError, UnicodeError, RecursionError) as exc:
        raise InputError("Invalid or ambiguous YAML input") from exc
