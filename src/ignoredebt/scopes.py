"""Bounded scope matching for the documented Trivy 0.77.0 compatibility profile."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote

from packageurl import PackageURL

_TYPES = {"apk", "deb", "rpm", "npm", "pypi", "maven", "golang", "generic"}


class ScopeError(ValueError):
    """Scope syntax is invalid or outside the compatibility profile."""


@dataclass(frozen=True)
class PurlIdentity:
    type: str
    namespace: str
    name: str
    version: str
    qualifiers: tuple[tuple[str, str], ...]
    subpath: str


@lru_cache(maxsize=2048)
def parse_purl(value: str) -> PurlIdentity:
    """Parse without Python-specific normalization; apply pinned Go adjustments."""
    if (
        len(value) > 4096
        or value != value.strip()
        or any(not c.isprintable() or c.isspace() for c in value)
        or re.search(r"%(?![0-9a-fA-F]{2})", value)
    ):
        raise ScopeError("Invalid or oversized PURL")
    # Reject ambiguous qualifiers before a parser could collapse duplicate keys.
    query = value.split("#", 1)[0].partition("?")[2]
    keys = [part.partition("=")[0].lower() for part in query.split("&") if part]
    if len(keys) != len(set(keys)):
        raise ScopeError("Duplicate PURL qualifiers")
    try:
        raw = PackageURL.from_string(
            "pkg:" + value[4:] if value[:4].lower() == "pkg:" else value, normalize_purl=False
        )
        if raw.type not in _TYPES:
            raise ScopeError("Unsupported PURL package type")
        namespace = unquote(raw.namespace or "", errors="strict")
        name = unquote(raw.name, errors="strict")
        version = unquote(raw.version or "", errors="strict")
        subpath = unquote(raw.subpath or "", errors="strict").strip("/")
        if any(segment in {".", ".."} for segment in subpath.split("/")):
            raise ScopeError("Unsupported PURL subpath")
        if raw.type in {"apk", "deb", "rpm", "golang"}:
            namespace = namespace.lower()
        if raw.type in {"apk", "deb", "golang"}:
            name = name.lower()
        elif raw.type == "pypi":
            name = name.replace("_", "-").lower()
        return PurlIdentity(
            raw.type,
            namespace,
            name,
            version,
            tuple(sorted((raw.qualifiers or {}).items())),
            subpath,
        )
    except (ValueError, UnicodeError) as exc:
        raise ScopeError("Invalid or unsupported PURL") from exc


def purl_matches(pattern: str, target: str | None) -> bool:
    # Trivy IgnoreFindings.matchPURL treats a nil target PURL as unconstrained.
    if target is None:
        return True
    expected, actual = parse_purl(pattern), parse_purl(target)
    return (
        (expected.type, expected.namespace, expected.name)
        == (actual.type, actual.namespace, actual.name)
        and (not expected.version or expected.version == actual.version)
        and (not expected.subpath or expected.subpath == actual.subpath)
        and all(dict(actual.qualifiers).get(k) == v for k, v in expected.qualifiers)
    )


def _path_tokens(segment: str) -> list[tuple[str, str]]:
    """Tokenize the supported single-segment glob subset."""
    tokens: list[tuple[str, str]] = []
    index = 0
    while index < len(segment):
        char = segment[index]
        if char == "[":
            close = segment.find("]", index + 1)
            if close < 0:
                raise ScopeError("Unsupported path character class")
            members = segment[index + 1 : close]
            if not 2 <= len(members) <= 8 or not members.isascii() or not members.isalnum():
                raise ScopeError("Unsupported path character class")
            tokens.append(("class", members))
            index = close + 1
        else:
            if char in "]{}\\":  # Other dialects remain unsupported.
                raise ScopeError("Unsupported path glob syntax")
            tokens.append(("glob" if char in "*?" else "literal", char))
            index += 1
    return tokens


def validate_path_pattern(pattern: str) -> None:
    """Support literals, *, ?, whole-segment **, and simple ASCII classes."""
    if (
        len(pattern) > 1024
        or len(pattern.split("/")) > 64
        or any(not c.isprintable() for c in pattern)
        or any("**" in segment and segment != "**" for segment in pattern.split("/"))
    ):
        raise ScopeError("Unsupported path glob syntax or size")
    for segment in pattern.split("/"):
        _path_tokens(segment)


def _segment_matches(pattern: str, target: str) -> bool:
    previous = [True] + [False] * len(target)
    for kind, token in _path_tokens(pattern):
        current = [previous[0] and token == "*"] + [False] * len(target)
        for index, char in enumerate(target, 1):
            current[index] = (
                (previous[index] or current[index - 1])
                if token == "*"
                else previous[index - 1]
                and (char in token if kind == "class" else token == "?" or token == char)
            )
        previous = current
    return previous[-1]


@lru_cache(maxsize=4096)
def path_matches(pattern: str, target: str) -> bool:
    """Slash-aware, case-sensitive matching with bounded dynamic programming."""
    validate_path_pattern(pattern)
    if len(target) > 4096 or len(target.split("/")) > 256:
        raise ScopeError("Target path exceeds supported limits")
    parts = target.split("/")
    previous = [True] + [False] * len(parts)
    for segment in pattern.split("/"):
        current = [previous[0] and segment == "**"] + [False] * len(parts)
        for index, part in enumerate(parts, 1):
            current[index] = (
                (previous[index] or current[index - 1])
                if segment == "**"
                else previous[index - 1] and _segment_matches(segment, part)
            )
        previous = current
    return previous[-1]
