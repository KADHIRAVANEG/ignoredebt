"""Parser and validator for targets.yaml manifest."""

from __future__ import annotations

import os
import re
from pathlib import Path

from ignoredebt.inputs import InputError, load_yaml
from ignoredebt.models import Manifest, TargetSpec

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_MAX_BYTES = 1024 * 1024  # 1 MiB


class ManifestError(ValueError):
    """Raised when targets.yaml is invalid or unsafe."""


def _resolve_safe_path(root: Path, rel: str, label: str) -> Path:
    if not isinstance(rel, str) or not rel.strip():
        raise ManifestError(f"Empty {label} path")
    if Path(rel).is_absolute():
        raise ManifestError("Absolute input paths are unsupported")
    candidate = Path(os.path.abspath(root / rel))
    root_resolved = Path(os.path.abspath(root))
    if not candidate.is_relative_to(root_resolved):
        raise ManifestError(f"Path escapes manifest root for {label}: {rel}")
    return candidate


def parse_manifest(path: Path) -> Manifest:
    """Parse and validate targets.yaml."""
    try:
        data, _ = load_yaml(path, _MAX_BYTES)
    except InputError as exc:
        raise ManifestError(str(exc)) from exc

    if not isinstance(data, dict):
        raise ManifestError(f"Expected mapping at root of {path}")

    schema_version = data.get("schema_version")
    if type(schema_version) is not int or schema_version != 1:
        raise ManifestError(f"Unsupported schema_version: {schema_version!r}")

    if set(data) - {"schema_version", "policy", "targets"}:
        raise ManifestError("Unsupported manifest field")

    policy = data.get("policy", {})
    if not isinstance(policy, dict):
        raise ManifestError("'policy' must be a mapping")
    if set(policy) - {"max_scan_age_hours"}:
        raise ManifestError("Unsupported policy field")
    max_age = policy.get("max_scan_age_hours", 24)
    if type(max_age) is not int or not 0 < max_age <= 87600:
        raise ManifestError(f"Invalid max_scan_age_hours: {max_age!r}")

    targets_raw = data.get("targets")
    if not isinstance(targets_raw, list) or len(targets_raw) == 0:
        raise ManifestError("'targets' must be a non-empty list")

    root = path.parent
    seen_names: set[str] = set()
    targets: list[TargetSpec] = []

    for idx, item in enumerate(targets_raw):
        if not isinstance(item, dict):
            raise ManifestError(f"Target at index {idx} must be a mapping")
        if set(item) - {"name", "image_digest", "report", "metadata", "platform"}:
            raise ManifestError("Unsupported target field")
        if "platform" in item and (
            not isinstance(item["platform"], str)
            or item["platform"] not in {"linux/amd64", "linux/arm64"}
        ):
            raise ManifestError("Unsupported target platform")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ManifestError(f"Target at index {idx} has invalid name")
        if name in seen_names:
            raise ManifestError(f"Duplicate target name: {name}")
        seen_names.add(name)

        digest = item.get("image_digest")
        if not isinstance(digest, str) or not _DIGEST_RE.match(digest):
            raise ManifestError(f"Target '{name}' has invalid image_digest: {digest!r}")

        report_path = _resolve_safe_path(root, item.get("report", ""), f"{name}.report")
        metadata_path = _resolve_safe_path(root, item.get("metadata", ""), f"{name}.metadata")

        targets.append(
            TargetSpec(
                name=name,
                image_digest=digest,
                report=report_path,
                metadata=metadata_path,
                platform=item.get("platform"),
            )
        )

    if len({t.report for t in targets}) != len(targets):
        raise ManifestError("Duplicate report path")
    if len({t.metadata for t in targets}) != len(targets):
        raise ManifestError("Duplicate metadata path")
    if {t.report for t in targets} & {t.metadata for t in targets}:
        raise ManifestError("Report and metadata paths must be distinct")

    return Manifest(
        schema_version=schema_version,
        max_scan_age_hours=max_age,
        targets=tuple(targets),
    )
