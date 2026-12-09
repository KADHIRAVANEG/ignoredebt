"""Digest-bound removal suggestions. Never applies a patch or rewrites input files."""

from __future__ import annotations

import difflib
import hashlib
import json
import re
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any

from ignoredebt.coverage import evaluate_coverage
from ignoredebt.exceptions import parse_ownership, rule_key
from ignoredebt.inputs import load_json, load_yaml_bytes, read_bytes
from ignoredebt.matcher import evaluate_rules
from ignoredebt.models import IgnoreRule, Verdict
from ignoredebt.parsers.ignore_yaml import parse_ignore_bytes
from ignoredebt.parsers.manifest import parse_manifest

MAX_SOURCE = 2 * 1024 * 1024


class PatchError(ValueError):
    """A safe complete suggestion or verification cannot be produced."""


def digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _leaf_end(node: Any) -> int:
    if node.tag.endswith(":map"):
        return int(
            max([node.start_mark.index] + [_leaf_end(n) for pair in node.value for n in pair])
        )
    if node.tag.endswith(":seq"):
        return int(max([node.start_mark.index] + [_leaf_end(n) for n in node.value]))
    return int(node.end_mark.index)


def removal_candidate(raw: bytes, selected: set[int], name: str) -> bytes:
    """Delete only bounded block-map item spans, preserving every other byte."""
    rules = parse_ignore_bytes(raw, Path(name))
    if not selected or not selected <= {rule.location.line for rule in rules}:
        raise PatchError("Removal selection is empty or stale")
    if any(not rule.is_supported for rule in rules):
        raise PatchError("Unsupported rules cannot be patched")
    _, root = load_yaml_bytes(raw, MAX_SOURCE)
    if root is None or not root.tag.endswith(":map") or root.flow_style:
        raise PatchError("Only block-style ignore documents can be patched")
    sequence = next((v for k, v in root.value if k.value == "vulnerabilities"), None)
    if sequence is None or not sequence.tag.endswith(":seq") or sequence.flow_style:
        raise PatchError("Only block-style vulnerability lists can be patched")
    text = raw.decode("utf-8")
    if "\r" in text.replace("\r\n", ""):
        raise PatchError("Bare carriage-return line endings are unsupported")
    lines = text.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    spans = []
    for node in sequence.value:
        line = node.start_mark.line
        if line + 1 not in selected:
            continue
        prefix = text[offsets[line] : node.start_mark.index]
        if (
            node.flow_style
            or not node.tag.endswith(":map")
            or not re.fullmatch(r" *- +", prefix)
            or not node.value
            or node.value[0][0].value != "id"
        ):
            raise PatchError("Ambiguous entry layout; manual review required")
        end = _leaf_end(node)
        if end and text[end - 1] != "\n":
            newline = text.find("\n", end)
            end = len(text) if newline == -1 else newline + 1
        spans.append((offsets[line], end))
    if len(spans) != len(selected):
        raise PatchError("Source locations do not identify unique entries")
    chunks = []
    cursor = 0
    for start, end in sorted(spans):
        if start < cursor:
            raise PatchError("Overlapping entry spans")
        chunks.append(text[cursor:start])
        cursor = end
    chunks.append(text[cursor:])
    proposed = "".join(chunks).encode("utf-8")
    remaining = parse_ignore_bytes(proposed, Path(name))

    def semantics(rule: IgnoreRule) -> dict[str, Any]:
        data = asdict(rule)
        data.pop("location")
        return data

    expected = [semantics(rule) for rule in rules if rule.location.line not in selected]
    if [semantics(rule) for rule in remaining] != expected:
        raise PatchError("Proposed edit changes retained rule semantics")
    return proposed


def unified_patch(raw: bytes, candidate: bytes, name: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", name) or name in {".", ".."}:
        raise PatchError("Unsafe patch filename")
    chunks = difflib.unified_diff(
        raw.decode().splitlines(keepends=True),
        candidate.decode().splitlines(keepends=True),
        fromfile="a/" + name,
        tofile="b/" + name,
        n=3,
    )
    result = [f"# IgnoreDebt review only; source {digest(raw)}\n"]
    for chunk in chunks:
        result.append(chunk)
        if not chunk.endswith("\n"):
            result.append("\n\\ No newline at end of file\n")
    return "".join(result).encode("utf-8")


def suggest(
    ignore: Path,
    manifest_path: Path,
    output: Path,
    expected_digest: str,
    now: datetime,
    exceptions: Path | None = None,
) -> int:
    """Evaluate fresh evidence and publish a new review bundle, never an input edit."""
    if ignore.is_symlink() or output.exists() or output.is_symlink():
        raise PatchError("Source symlinks or existing output are unsupported")
    raw = read_bytes(ignore, MAX_SOURCE)
    if digest(raw) != expected_digest:
        raise PatchError("Ignore file does not match expected digest")
    rules = parse_ignore_bytes(raw, ignore)
    manifest_raw = read_bytes(manifest_path, 1024 * 1024)
    manifest = parse_manifest(manifest_path)
    snapshots: list[tuple[Path, int, str]] = [
        (ignore, MAX_SOURCE, digest(raw)),
        (manifest_path, 1024 * 1024, digest(manifest_raw)),
    ]
    for target in manifest.targets:
        snapshots.extend(
            [
                (
                    target.report,
                    50 * 1024 * 1024,
                    digest(read_bytes(target.report, 50 * 1024 * 1024)),
                ),
                (target.metadata, 1024 * 1024, digest(read_bytes(target.metadata, 1024 * 1024))),
            ]
        )
    ownership = None
    if exceptions is not None:
        snapshots.append((exceptions, 1024 * 1024, digest(read_bytes(exceptions, 1024 * 1024))))
        ownership = parse_ownership(exceptions, rules)
    result = evaluate_rules(rules, evaluate_coverage(manifest, now), now, ownership)
    if not result.is_complete:
        raise PatchError("Incomplete or unsupported evaluation; no patch generated")
    selected = [d for d in result.decisions if d.verdict == Verdict.UNMATCHED_IN_SCOPE]
    if not selected:
        return result.exit_code
    if len(selected) > 10000:
        raise PatchError("Too many removal candidates for one review bundle")
    if ownership is not None and any(rule_key(d.rule) in ownership for d in selected):
        raise PatchError("Removal would orphan ownership metadata; edit those rules manually")
    candidate = removal_candidate(raw, {d.rule.location.line for d in selected}, ignore.name)
    patch = unified_patch(raw, candidate, ignore.name)
    # Detect ordinary concurrent changes. This is not a hostile-filesystem/ABA guarantee.
    for path, limit, expected in snapshots:
        if digest(read_bytes(path, limit)) != expected:
            raise PatchError("An evaluated input changed; regenerate from stable inputs")
    metadata = {
        "schema_version": 1,
        "review_only": True,
        "source_name": ignore.name,
        "source_digest": digest(raw),
        "candidate_digest": digest(candidate),
        "patch_digest": digest(patch),
        "evaluated_at": result.evaluated_at,
        "removed_rules": [
            {"id": d.rule.id, "line": d.rule.location.line, "rule_key": rule_key(d.rule)}
            for d in selected
        ],
        "input_digests": [
            {"name": path.name, "digest": expected} for path, _, expected in snapshots
        ],
    }
    # A private new directory; metadata is the completion marker, written last.
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    with (output / "review.patch").open("xb") as stream:
        stream.write(patch)
    with (output / "review.json").open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(metadata, indent=2) + "\n")
    return result.exit_code


def verify_patch(ignore: Path, bundle: Path) -> None:
    """Verify source/artifact consistency only; do not certify current scan eligibility."""
    if ignore.is_symlink() or any(
        (bundle / name).is_symlink() for name in ("review.json", "review.patch")
    ):
        raise PatchError("Symlinked review artifacts are unsupported")
    metadata = load_json(bundle / "review.json", 4 * 1024 * 1024)
    if not isinstance(metadata, dict) or type(metadata.get("schema_version")) is not int:
        raise PatchError("Invalid bundle metadata")
    if metadata["schema_version"] != 1 or metadata.get("review_only") is not True:
        raise PatchError("Unsupported review bundle")
    raw = read_bytes(ignore, MAX_SOURCE)
    if metadata.get("source_name") != ignore.name or metadata.get("source_digest") != digest(raw):
        raise PatchError("Stale or wrong source file")
    patch = read_bytes(bundle / "review.patch", 8 * 1024 * 1024)
    if metadata.get("patch_digest") != digest(patch):
        raise PatchError("Patch artifact changed")
    records = metadata.get("removed_rules")
    if not isinstance(records, list) or not records or len(records) > 10000:
        raise PatchError("Invalid removal records")
    rules = {r.location.line: r for r in parse_ignore_bytes(raw, ignore)}
    selected: set[int] = set()
    for record in records:
        if not isinstance(record, dict) or type(record.get("line")) is not int:
            raise PatchError("Invalid removal record")
        line = record["line"]
        rule = rules.get(line)
        if (
            rule is None
            or line in selected
            or record.get("id") != rule.id
            or record.get("rule_key") != rule_key(rule)
        ):
            raise PatchError("Removal selection changed")
        selected.add(line)
    candidate = removal_candidate(raw, selected, ignore.name)
    if digest(candidate) != metadata.get("candidate_digest"):
        raise PatchError("Candidate artifact changed")
    if unified_patch(raw, candidate, ignore.name) != patch:
        raise PatchError("Patch does not match the declared removal-only edit")
