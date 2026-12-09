"""Parser for Trivy vulnerability JSON reports (SchemaVersion 2)."""

from __future__ import annotations

from pathlib import Path

from ignoredebt.inputs import InputError, load_json
from ignoredebt.models import Finding

_MAX_BYTES = 50 * 1024 * 1024  # 50 MiB


class TrivyReportError(ValueError):
    """Raised when a Trivy JSON report is malformed or unsupported."""


def parse_trivy_report(path: Path, target_name: str) -> list[Finding]:
    """Parse a Trivy JSON report into normalized Finding objects."""
    try:
        data = load_json(path, _MAX_BYTES)
    except InputError as exc:
        raise TrivyReportError("Invalid JSON report") from exc

    if not isinstance(data, dict):
        raise TrivyReportError(f"Expected JSON object in {path}")

    schema_version = data.get("SchemaVersion")
    if schema_version != 2:
        raise TrivyReportError("Unsupported Trivy SchemaVersion")

    results = data.get("Results")
    if "Results" not in data:
        raise TrivyReportError("Missing Results collection")
    if results is None:
        return []
    if not isinstance(results, list):
        raise TrivyReportError(f"'Results' must be a list in {path}")

    findings: list[Finding] = []
    for res in results:
        if not isinstance(res, dict):
            raise TrivyReportError("Invalid result record")
        artifact_target = res.get("Target")
        vulns = res.get("Vulnerabilities", [])
        if vulns is None:
            vulns = []
        if not isinstance(vulns, list):
            raise TrivyReportError("Invalid Vulnerabilities collection")
        for vuln in vulns:
            if not isinstance(vuln, dict):
                raise TrivyReportError("Invalid vulnerability record")
            vuln_id = vuln.get("VulnerabilityID")
            if not isinstance(vuln_id, str) or not vuln_id.strip():
                raise TrivyReportError("Missing vulnerability identifier")
            pkg_ident = vuln.get("PkgIdentifier")
            purl = pkg_ident.get("PURL") if isinstance(pkg_ident, dict) else None
            if pkg_ident is not None and not isinstance(pkg_ident, dict):
                raise TrivyReportError("Invalid package identifier")
            for field_value in (artifact_target, vuln.get("PkgPath"), purl):
                if field_value is not None and not isinstance(field_value, str):
                    raise TrivyReportError("Invalid scope metadata type")
            findings.append(
                Finding(
                    vulnerability_id=vuln_id,
                    target_name=target_name,
                    pkg_name=vuln.get("PkgName") if isinstance(vuln.get("PkgName"), str) else None,
                    pkg_purl=purl if isinstance(purl, str) else None,
                    artifact_target=artifact_target if isinstance(artifact_target, str) else None,
                    pkg_path=vuln.get("PkgPath"),
                )
            )
    return findings
