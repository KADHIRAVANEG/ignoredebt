"""CLI entrypoint for IgnoreDebt."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from ignoredebt.coverage import evaluate_coverage
from ignoredebt.evidence import EvidenceError, parse_evidence_data
from ignoredebt.exceptions import parse_ownership
from ignoredebt.filesystem import publish_file, stable_inputs, verify_inputs
from ignoredebt.inputs import InputError, read_bytes
from ignoredebt.matcher import evaluate_rules
from ignoredebt.parsers.ignore_yaml import IgnoreParseError, parse_ignore_file
from ignoredebt.parsers.manifest import ManifestError, parse_manifest
from ignoredebt.parsers.trivy_json import TrivyReportError, parse_trivy_report
from ignoredebt.reports import (
    render_json,
    render_markdown,
    render_sarif,
    render_sarif_error,
    render_terminal,
)

app = typer.Typer(
    name="ignoredebt",
    help="Review Trivy vulnerability ignore rules against declared scan evidence.",
    no_args_is_help=True,
)


class OutputFormat(StrEnum):
    terminal = "terminal"
    json = "json"
    markdown = "markdown"
    sarif = "sarif"


@app.callback()
def main() -> None:
    """IgnoreDebt CLI."""


@app.command()
def check(
    ignore: Annotated[Path, typer.Option("--ignore", help="Path to .trivyignore.yaml")],
    manifest: Annotated[Path, typer.Option("--manifest", help="Path to targets.yaml")],
    output_format: Annotated[
        OutputFormat, typer.Option("--format", help="Output format")
    ] = OutputFormat.terminal,
    exceptions: Annotated[
        Path | None, typer.Option("--exceptions", help="Optional ownership/review metadata sidecar")
    ] = None,
    now: Annotated[
        str | None,
        typer.Option("--now", help="Demo/test clock override (ISO-8601); omit for real reviews."),
    ] = None,
) -> None:
    """Evaluate ignore rules against declared scan reports."""
    error_code = "invalid_clock"
    try:
        current_time = (
            datetime.fromisoformat(now.replace("Z", "+00:00"))
            if now is not None
            else datetime.now(UTC)
        )
        if current_time.tzinfo is None:
            raise ValueError("Review clock requires an explicit timezone")

        with stable_inputs():
            error_code = "invalid_ignore"
            rules = parse_ignore_file(ignore)
            error_code = "invalid_manifest"
            parsed_manifest = parse_manifest(manifest)
            error_code = "invalid_exceptions"
            ownership = parse_ownership(exceptions, rules) if exceptions is not None else None
            error_code = "evaluation_failed"
            coverages = evaluate_coverage(parsed_manifest, now=current_time)
            result = evaluate_rules(rules, coverages, now=current_time, ownership=ownership)
    except (IgnoreParseError, ManifestError, ValueError, OSError) as exc:
        if output_format == OutputFormat.json:
            typer.echo(json.dumps({"error_schema_version": 1, "code": error_code, "exit_code": 2}))
        elif output_format == OutputFormat.sarif:
            typer.echo(render_sarif_error(error_code))
        else:
            typer.echo(
                "Error: invalid or unreadable input; check supported formats and paths.", err=True
            )
        raise typer.Exit(code=2) from exc

    if output_format == OutputFormat.json:
        typer.echo(render_json(result))
    elif output_format == OutputFormat.markdown:
        typer.echo(render_markdown(result))
    elif output_format == OutputFormat.sarif:
        typer.echo(render_sarif(result))
    else:
        typer.echo(render_terminal(result))

    raise typer.Exit(code=result.exit_code)


@app.command()
def produce(
    *,
    report: Annotated[Path, typer.Option("--report", help="Path to Trivy JSON report")],
    image_digest: Annotated[str, typer.Option("--image-digest", help="Immutable image sha256")],
    output: Annotated[Path, typer.Option("--output", help="Output *.evidence.json path")],
    platform: Annotated[str, typer.Option("--platform", help="Target platform")] = "linux/amd64",
    scanner_version: Annotated[str, typer.Option("--scanner-version", help="Trivy version string")],
    db_digest: Annotated[str, typer.Option("--db-digest", help="Vulnerability DB digest")],
    unfiltered: Annotated[
        bool,
        typer.Option("--unfiltered", help="Assert successful scan without filtering/suppression"),
    ] = False,
) -> None:
    """Record explicit producer claims; does not run or authenticate a scan."""
    if not unfiltered:
        typer.echo("Error: explicit --unfiltered producer assertion is required", err=True)
        raise typer.Exit(code=2)
    try:
        with stable_inputs():
            if report.resolve() == output.resolve() or output.exists():
                raise ValueError("Refusing to overwrite an input or existing evidence")
            parse_trivy_report(report, target_name="producer")
            report_digest = (
                f"sha256:{hashlib.sha256(read_bytes(report, 50 * 1024 * 1024)).hexdigest()}"
            )
            payload = {
                "image_digest": image_digest,
                "platform": platform,
                "report_digest": report_digest,
                "completed_at": datetime.now(UTC).isoformat(),
                "status": "success",
                "scanner_version": scanner_version,
                "report_format": "json",
                "db_digest": db_digest,
                "filtered_or_suppressed": False,
            }
            parse_evidence_data(payload)
            verify_inputs()
            publish_file(output, (json.dumps(payload, indent=2) + "\n").encode())
    except (InputError, EvidenceError, TrivyReportError, ValueError, OSError):
        typer.echo("Error: invalid producer claims, report, or output path", err=True)
        raise typer.Exit(code=2) from None
    typer.echo("Wrote producer evidence; provenance is not authenticated.")


@app.command()
def scan(
    image: Annotated[str, typer.Option("--image", help="Public image repository@sha256 digest")],
    output_dir: Annotated[Path, typer.Option("--output-dir", help="New evidence bundle directory")],
    cache_dir: Annotated[Path, typer.Option("--cache-dir", help="Prepared Trivy cache")],
    trivy: Annotated[str, typer.Option("--trivy", help="Trivy 0.77.0 executable")] = "trivy",
    platform: Annotated[str, typer.Option("--platform")] = "linux/amd64",
) -> None:
    """Scan a pinned public image with isolated settings and bind its evidence."""
    import subprocess

    from ignoredebt.scanner import ScanError, scan_image

    try:
        scan_image(image, output_dir, cache_dir, trivy, platform)
    except (
        ScanError,
        InputError,
        TrivyReportError,
        OSError,
        ValueError,
        subprocess.SubprocessError,
    ):
        typer.echo(
            "Error: scan failed or inputs unsupported; no complete bundle is guaranteed.", err=True
        )
        raise typer.Exit(code=2) from None
    typer.echo("Scan complete. Bundle contains report.json, report.evidence.json, targets.yaml.")


@app.command("suggest")
def suggest_patch(
    ignore: Annotated[Path, typer.Option("--ignore")],
    manifest: Annotated[Path, typer.Option("--manifest")],
    expected_digest: Annotated[
        str, typer.Option("--expected-digest", help="Expected original ignore file sha256:<hex>")
    ],
    output_dir: Annotated[Path, typer.Option("--output-dir", help="New review bundle directory")],
    exceptions: Annotated[Path | None, typer.Option("--exceptions")] = None,
    now: Annotated[str | None, typer.Option("--now", help="Demo/test clock override")] = None,
) -> None:
    """Generate a removal-only patch for human review; never applies it."""
    from ignoredebt.patches import suggest

    try:
        current = datetime.fromisoformat(now.replace("Z", "+00:00")) if now else datetime.now(UTC)
        if current.tzinfo is None:
            raise ValueError("Review clock requires a timezone")
        code = suggest(ignore, manifest, output_dir, expected_digest, current, exceptions)
    except (ValueError, OSError):
        typer.echo(
            "Error: cannot safely generate a review patch; check digest, evidence, "
            "layout, ownership, and output path.",
            err=True,
        )
        raise typer.Exit(2) from None
    typer.echo(
        "Review bundle generated; no inputs changed."
        if output_dir.exists()
        else "No removal patch generated; inspect lifecycle review issues with check."
    )
    raise typer.Exit(code)


@app.command("verify-patch")
def verify_review_patch(
    ignore: Annotated[Path, typer.Option("--ignore")],
    bundle: Annotated[Path, typer.Option("--bundle")],
) -> None:
    """Check source and patch consistency without applying any edit."""
    from ignoredebt.patches import verify_patch

    try:
        verify_patch(ignore, bundle)
    except (ValueError, OSError):
        typer.echo("Error: invalid, changed, or stale review bundle.", err=True)
        raise typer.Exit(2) from None
    typer.echo(
        "Source/patch integrity verified. Reevaluate evidence before approval; no edits applied."
    )


@app.command("build-manifest")
def build_manifest(
    output: Annotated[
        Path, typer.Option("--output", help="New manifest beside bundle directories")
    ],
    expect: Annotated[
        list[str],
        typer.Option("--expect", help="Required NAME=PLATFORM[@sha256:DIGEST], repeatable"),
    ],
) -> None:
    """Combine single-target scan bundles from explicitly named subdirectories."""
    targets = []
    names: set[str] = set()
    ages = []
    try:
        if not expect:
            raise ValueError("At least one --expect NAME=PLATFORM is required")
        if len(expect) > 4096:
            raise ValueError("Too many expected targets")
        with stable_inputs():
            for entry in expect:
                name, separator, platform_and_digest = entry.partition("=")
                platform, digest_separator, expected_digest = platform_and_digest.partition("@")
                if (
                    not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name)
                    or platform
                    not in {
                        "linux/amd64",
                        "linux/arm64",
                    }
                    or not separator
                    or (
                        digest_separator
                        and not re.fullmatch(r"sha256:[0-9a-f]{64}", expected_digest)
                    )
                ):
                    raise ValueError("Invalid --expect NAME=PLATFORM")
                if name in names:
                    raise ValueError(f"Duplicate expected target {name}")
                names.add(name)
                root = output.absolute().parent
                try:
                    bundle = parse_manifest(root / name / "targets.yaml")
                except ManifestError:
                    raise ValueError(f"Missing or invalid bundle for {name}") from None
                if len(bundle.targets) != 1 or bundle.targets[0].platform != platform:
                    raise ValueError(f"Expected one {platform} target in bundle {name}")
                target = bundle.targets[0]
                if digest_separator and target.image_digest != expected_digest:
                    raise ValueError(f"Expected image digest mismatch for {name}")
                ages.append(bundle.max_scan_age_hours)
                targets.append(
                    dict(
                        name=name,
                        platform=platform,
                        image_digest=target.image_digest,
                        report=str(target.report.relative_to(root)),
                        metadata=str(target.metadata.relative_to(root)),
                    )
                )
            payload = dict(
                schema_version=1, policy=dict(max_scan_age_hours=min(ages)), targets=targets
            )
            raw = (json.dumps(payload, indent=2) + "\n").encode()
            if len(raw) > 1024 * 1024:
                raise ValueError("Combined manifest exceeds size limit")
            verify_inputs()
            publish_file(output, raw)
    except OSError:
        typer.echo("Error: cannot create manifest at output path", err=True)
        raise typer.Exit(2) from None
    except ValueError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(2) from None
