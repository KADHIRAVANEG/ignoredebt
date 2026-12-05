"""CLI entrypoint for IgnoreDebt."""

from __future__ import annotations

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
