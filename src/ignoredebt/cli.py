"""CLI entrypoint for IgnoreDebt."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from ignoredebt.coverage import evaluate_coverage
from ignoredebt.matcher import evaluate_rules
from ignoredebt.parsers.ignore_yaml import IgnoreParseError, parse_ignore_file
from ignoredebt.parsers.manifest import ManifestError, parse_manifest
from ignoredebt.reports import render_json, render_markdown, render_terminal

app = typer.Typer(
    name="ignoredebt",
    help="Review Trivy vulnerability ignore rules against declared scan evidence.",
    no_args_is_help=True,
)


class OutputFormat(StrEnum):
    terminal = "terminal"
    json = "json"
    markdown = "markdown"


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
    now: Annotated[
        str | None,
        typer.Option("--now", hidden=True, help="Override current UTC time (ISO-8601)."),
    ] = None,
) -> None:
    """Evaluate ignore rules against declared scan reports."""
    try:
        current_time = (
            datetime.fromisoformat(now.replace("Z", "+00:00"))
            if now is not None
            else datetime.now(UTC)
        )
        if current_time.tzinfo is None:
            current_time = current_time.replace(tzinfo=UTC)

        rules = parse_ignore_file(ignore)
        parsed_manifest = parse_manifest(manifest)
    except (IgnoreParseError, ManifestError, ValueError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    coverages = evaluate_coverage(parsed_manifest, now=current_time)
    result = evaluate_rules(rules, coverages)

    if output_format == OutputFormat.json:
        typer.echo(render_json(result))
    elif output_format == OutputFormat.markdown:
        typer.echo(render_markdown(result))
    else:
        typer.echo(render_terminal(result))

    raise typer.Exit(code=result.exit_code)


@app.command()
def produce(
    report: Annotated[Path, typer.Option("--report", help="Path to Trivy JSON report")],
    image_digest: Annotated[str, typer.Option("--image-digest", help="Immutable image sha256")],
    output: Annotated[Path, typer.Option("--output", help="Output *.evidence.json path")],
    platform: Annotated[str, typer.Option("--platform", help="Target platform")] = "linux/amd64",
    scanner_version: Annotated[
        str, typer.Option("--scanner-version", help="Trivy version string")
    ] = "trivy",
    db_digest: Annotated[
        str, typer.Option("--db-digest", help="Vulnerability DB digest")
    ] = "sha256:" + "0" * 64,
) -> None:
    """Generate a producer *.evidence.json file for a Trivy JSON report."""
    if not report.is_file():
        typer.echo(f"Error: report not found: {report}", err=True)
        raise typer.Exit(code=2)

    report_digest = f"sha256:{hashlib.sha256(report.read_bytes()).hexdigest()}"
    payload = {
        "image_digest": image_digest,
        "platform": platform,
        "report_digest": report_digest,
        "completed_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": "success",
        "scanner_version": scanner_version,
        "report_format": "json",
        "db_digest": db_digest,
        "filtered_or_suppressed": False,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    typer.echo(f"Wrote evidence to {output}")
