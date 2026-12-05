"""Parser for Trivy vulnerability JSON reports (SchemaVersion 2)."""

from __future__ import annotations

import json
from pathlib import Path

from ignoredebt.models import Finding

_MAX_BYTES = 50 * 1024 * 1024  # 50 MiB


class TrivyReportError(ValueError):
    """Raised when a Trivy JSON report is malformed or unsupported."""


def parse_trivy_report(path: Path, target_name: str) -> list[Finding]:
    """Parse a Trivy JSON report into normalized Finding objects."""
    if not path.is_file():
        raise TrivyReportError(f"Report file not found: {path}")
    raw = path.read_bytes()
    if len(raw) > _MAX_BYTES:
        raise TrivyReportError(f"Report exceeds {_MAX_BYTES} bytes: {path}")

    try:
        data = json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise TrivyReportError(f"Invalid JSON in {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise TrivyReportError(f"Expected JSON object in {path}")

    schema_version = data.get("SchemaVersion")
    if schema_version != 2:
        raise TrivyReportError(f"Unsupported Trivy SchemaVersion {schema_version!r} in {path}")

    results = data.get("Results")
    if results is None:
        return []
    if not isinstance(results, list):
        raise TrivyReportError(f"'Results' must be a list in {path}")

    findings: list[Finding] = []
    for res in results:
        if not isinstance(res, dict):
            continue
        artifact_target = res.get("Target")
        vulns = res.get("Vulnerabilities") or []
        if not isinstance(vulns, list):
            continue
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            vuln_id = vuln.get("VulnerabilityID")
            if not isinstance(vuln_id, str) or not vuln_id:
                continue
            pkg_ident = vuln.get("PkgIdentifier")
            purl = pkg_ident.get("PURL") if isinstance(pkg_ident, dict) else None
            findings.append(
                Finding(
                    vulnerability_id=vuln_id,
                    target_name=target_name,
                    pkg_name=vuln.get("PkgName") if isinstance(vuln.get("PkgName"), str) else None,
                    pkg_purl=purl if isinstance(purl, str) else None,
                    artifact_target=artifact_target if isinstance(artifact_target, str) else None,
                )
            )
    return findings
