"""Parser and validator for targets.yaml manifest."""

from __future__ import annotations

import re
from pathlib import Path

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from ignoredebt.models import Manifest, TargetSpec

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_MAX_BYTES = 1024 * 1024  # 1 MiB


class ManifestError(ValueError):
    """Raised when targets.yaml is invalid or unsafe."""


def _resolve_safe_path(root: Path, rel: str, label: str) -> Path:
    if not isinstance(rel, str) or not rel.strip():
        raise ManifestError(f"Empty {label} path")
    candidate = (root / rel).resolve()
    root_resolved = root.resolve()
    if not candidate.is_relative_to(root_resolved):
        raise ManifestError(f"Path escapes manifest root for {label}: {rel}")
    return candidate


def parse_manifest(path: Path) -> Manifest:
    """Parse and validate targets.yaml."""
    if not path.is_file():
        raise ManifestError(f"Manifest file not found: {path}")
    raw = path.read_bytes()
    if len(raw) > _MAX_BYTES:
        raise ManifestError(f"Manifest exceeds {_MAX_BYTES} bytes: {path}")

    yaml = YAML(typ="safe")
    try:
        data = yaml.load(raw.decode("utf-8"))
    except (YAMLError, UnicodeDecodeError) as exc:
        raise ManifestError(f"Invalid YAML in manifest {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ManifestError(f"Expected mapping at root of {path}")

    schema_version = data.get("schema_version")
    if schema_version != 1:
        raise ManifestError(f"Unsupported schema_version: {schema_version!r}")

    policy = data.get("policy") or {}
    if not isinstance(policy, dict):
        raise ManifestError("'policy' must be a mapping")
    max_age = policy.get("max_scan_age_hours", 24)
    if not isinstance(max_age, int) or max_age <= 0:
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
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ManifestError(f"Target at index {idx} has invalid name")
        if name in seen_names:
            raise ManifestError(f"Duplicate target name: {name}")
        seen_names.add(name)

        digest = item.get("image_digest")
        if not isinstance(digest, str) or not _DIGEST_RE.match(digest):
            raise ManifestError(f"Target '{name}' has invalid image_digest: {digest!r}")

        report_path = _resolve_safe_path(root, str(item.get("report", "")), f"{name}.report")
        metadata_path = _resolve_safe_path(root, str(item.get("metadata", "")), f"{name}.metadata")

        targets.append(
            TargetSpec(
                name=name,
                image_digest=digest,
                report=report_path,
                metadata=metadata_path,
            )
        )

    return Manifest(
        schema_version=schema_version,
        max_scan_age_hours=max_age,
        targets=tuple(targets),
    )
