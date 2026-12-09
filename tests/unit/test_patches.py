"""Removal-only text edits must preserve unrelated bytes and apply cleanly."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from ignoredebt.inputs import InputError
from ignoredebt.parsers.ignore_yaml import parse_ignore_bytes
from ignoredebt.patches import PatchError, removal_candidate, unified_patch


@pytest.mark.parametrize(
    "source,selected,retained",
    [
        (
            "# header\nvulnerabilities:\n  # before A\n  - id: A # inline\n"
            "    statement: accepted\n"
            "  # before B\n  - id: B\n  # footer\n",
            {4},
            "# header\nvulnerabilities:\n  # before A\n  # before B\n  - id: B\n  # footer\n",
        ),
        ("vulnerabilities:\n- id: A\n- id: B\n", {2, 3}, "vulnerabilities:\n"),
        ("vulnerabilities:\n  - id: A", {2}, "vulnerabilities:\n"),
        (
            "# café\nvulnerabilities:\n  - id: A\n  - id: B\n",
            {3},
            "# café\nvulnerabilities:\n  - id: B\n",
        ),
        (
            "vulnerabilities:\r\n  - id: A\r\n  # keep\r\n  - id: B\r\n",
            {2},
            "vulnerabilities:\r\n  # keep\r\n  - id: B\r\n",
        ),
        (
            "vulnerabilities:\n  - id: A\n    statement: |\n      text\n      # body\n"
            "  # keep footer\n  - id: B\n",
            {2},
            "vulnerabilities:\n  # keep footer\n  - id: B\n",
        ),
    ],
)
def test_exact_retained_bytes_and_git_applicability(
    tmp_path: Path, source: str, selected: set[int], retained: str
) -> None:
    raw = source.encode()
    candidate = removal_candidate(raw, selected, ".trivyignore.yaml")
    assert candidate == retained.encode()
    target = tmp_path / ".trivyignore.yaml"
    target.write_bytes(raw)
    patch = tmp_path / "review.patch"
    patch.write_bytes(unified_patch(raw, candidate, target.name))
    # Git is only executed by this test, in a throwaway directory; never by the product.
    checked = subprocess.run(
        ["git", "apply", "--check", str(patch)], cwd=tmp_path, capture_output=True
    )
    assert checked.returncode == 0, checked.stderr
    applied = subprocess.run(["git", "apply", str(patch)], cwd=tmp_path, capture_output=True)
    assert applied.returncode == 0, applied.stderr
    assert target.read_bytes() == candidate
    assert parse_ignore_bytes(candidate, target) is not None


@pytest.mark.parametrize(
    "source",
    [
        "vulnerabilities: [{id: A}]\n",
        "vulnerabilities:\n  - {id: A}\n",
        "vulnerabilities:\n  - statement: accepted\n    id: A\n",
        "vulnerabilities:\n  - id: A\n    future_field: true\n",
    ],
)
def test_ambiguous_or_unsupported_layouts_are_refused(source: str) -> None:
    raw = source.encode()
    rules = parse_ignore_bytes(raw, Path("ignore.yaml"))
    with pytest.raises((PatchError, InputError)):
        removal_candidate(raw, {rules[0].location.line}, "ignore.yaml")


def test_duplicate_advisories_keep_distinct_scopes() -> None:
    raw = b"vulnerabilities:\n  - id: A\n    paths: [web/**]\n  - id: A\n    paths: [worker/**]\n"
    candidate = removal_candidate(raw, {2}, "ignore.yaml")
    assert candidate == b"vulnerabilities:\n  - id: A\n    paths: [worker/**]\n"


@pytest.mark.parametrize("name", ["../ignore.yaml", "a b.yaml", "a\nheader", ".", ".."])
def test_patch_headers_refuse_unsafe_names(name: str) -> None:
    with pytest.raises(PatchError):
        unified_patch(b"a", b"b", name)


def test_stale_source_location_refused() -> None:
    with pytest.raises(PatchError):
        removal_candidate(b"vulnerabilities:\n  - id: A\n", {10}, "ignore.yaml")
