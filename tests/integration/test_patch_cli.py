"""CLI patch recommendations must not mutate inputs or bypass evidence gates."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ignoredebt.cli import app
from ignoredebt.exceptions import rule_key
from ignoredebt.parsers.ignore_yaml import parse_ignore_file
from ignoredebt.patches import PatchError, digest, suggest, verify_patch

FIXTURES = Path(__file__).parents[1] / "fixtures"
NOW = datetime(2026, 12, 5, 12, 30, tzinfo=UTC)
runner = CliRunner()


def case(tmp_path: Path, name: str = "unmatched") -> Path:
    root = tmp_path / "case"
    shutil.copytree(FIXTURES / name, root)
    return root


def arguments(root: Path, output: Path) -> list[str]:
    return [
        "suggest",
        "--ignore",
        str(root / ".trivyignore.yaml"),
        "--manifest",
        str(root / "targets.yaml"),
        "--expected-digest",
        digest((root / ".trivyignore.yaml").read_bytes()),
        "--output-dir",
        str(output),
        "--now",
        NOW.isoformat(),
    ]


def test_generates_verifiable_bundle_without_touching_inputs(tmp_path: Path) -> None:
    root = case(tmp_path)
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    output = tmp_path / "review"
    result = runner.invoke(app, arguments(root, output))
    assert result.exit_code == 1, result.output
    assert set(p.name for p in output.iterdir()) == {"review.patch", "review.json"}
    metadata = json.loads((output / "review.json").read_text())
    assert metadata["source_digest"] == digest(before[root / ".trivyignore.yaml"])
    assert metadata["removed_rules"][0]["id"] == "DEMO-FINDING-B"
    assert metadata["review_only"] is True
    checked = runner.invoke(
        app, ["verify-patch", "--ignore", str(root / ".trivyignore.yaml"), "--bundle", str(output)]
    )
    assert checked.exit_code == 0, checked.output
    assert all(path.read_bytes() == raw for path, raw in before.items())


@pytest.mark.parametrize("fixture", ["incomplete", "unsupported"])
def test_uncertain_evaluation_produces_no_artifact(tmp_path: Path, fixture: str) -> None:
    root = case(tmp_path, fixture)
    output = tmp_path / "review"
    result = runner.invoke(app, arguments(root, output))
    assert result.exit_code == 2 and not output.exists()


def test_matched_and_expired_only_rules_are_not_removal_candidates(tmp_path: Path) -> None:
    root = case(tmp_path, "still-matched")
    ignore = root / ".trivyignore.yaml"
    output = tmp_path / "review"
    assert runner.invoke(app, arguments(root, output)).exit_code == 0
    assert not output.exists()
    ignore.write_text(ignore.read_text() + "    expired_at: 2026-12-04\n")
    assert runner.invoke(app, arguments(root, output)).exit_code == 1
    assert not output.exists()


def test_wrong_expected_digest_is_refused(tmp_path: Path) -> None:
    root = case(tmp_path)
    output = tmp_path / "review"
    args = arguments(root, output)
    args[args.index("--expected-digest") + 1] = "sha256:" + "f" * 64
    result = runner.invoke(app, args)
    assert result.exit_code == 2 and not output.exists()


def test_existing_output_is_never_overwritten(tmp_path: Path) -> None:
    root = case(tmp_path)
    output = tmp_path / "review"
    output.mkdir()
    marker = output / "keep"
    marker.write_text("user content")
    assert runner.invoke(app, arguments(root, output)).exit_code == 2
    assert marker.read_text() == "user content"


@pytest.mark.parametrize(
    "artifact", ["source", "patch", "candidate-digest", "record", "patch-and-hash"]
)
def test_stale_or_modified_bundle_is_rejected(tmp_path: Path, artifact: str) -> None:
    root = case(tmp_path)
    output = tmp_path / "review"
    assert runner.invoke(app, arguments(root, output)).exit_code == 1
    metadata_path = output / "review.json"
    metadata = json.loads(metadata_path.read_text())
    if artifact == "source":
        path = root / ".trivyignore.yaml"
        path.write_bytes(path.read_bytes() + b"# changed\n")
    elif artifact in {"patch", "patch-and-hash"}:
        path = output / "review.patch"
        path.write_bytes(path.read_bytes() + b"+injected text\n")
        if artifact == "patch-and-hash":
            metadata["patch_digest"] = digest(path.read_bytes())
    elif artifact == "candidate-digest":
        metadata["candidate_digest"] = "sha256:" + "f" * 64
    else:
        metadata["removed_rules"][0]["line"] += 1
    metadata_path.write_text(json.dumps(metadata))
    with pytest.raises(PatchError):
        verify_patch(root / ".trivyignore.yaml", output)


def test_orphaned_owner_is_prevented(tmp_path: Path) -> None:
    root = case(tmp_path)
    rule = parse_ignore_file(root / ".trivyignore.yaml")[0]
    owners = root / "exceptions.yaml"
    owners.write_text(
        json.dumps(
            {"schema_version": 1, "exceptions": [{"rule_key": rule_key(rule), "owner": "team"}]}
        )
    )
    output = tmp_path / "review"
    result = runner.invoke(app, arguments(root, output) + ["--exceptions", str(owners)])
    assert result.exit_code == 2 and not output.exists()


def test_concurrent_source_change_prevents_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import ignoredebt.patches as module

    root = case(tmp_path)
    ignore = root / ".trivyignore.yaml"
    expected = digest(ignore.read_bytes())
    original = module.evaluate_coverage

    def changed(*args, **kwargs):
        result = original(*args, **kwargs)
        ignore.write_bytes(ignore.read_bytes() + b"# concurrent change\n")
        return result

    monkeypatch.setattr(module, "evaluate_coverage", changed)
    with pytest.raises(PatchError, match="changed"):
        suggest(ignore, root / "targets.yaml", tmp_path / "review", expected, NOW)
    assert not (tmp_path / "review").exists()


def test_symlinked_artifact_is_refused(tmp_path: Path) -> None:
    root = case(tmp_path)
    output = tmp_path / "review"
    assert runner.invoke(app, arguments(root, output)).exit_code == 1
    patch = output / "review.patch"
    real = tmp_path / "moved.patch"
    patch.rename(real)
    patch.symlink_to(real)
    with pytest.raises(PatchError, match="Symlink"):
        verify_patch(root / ".trivyignore.yaml", output)


def test_only_unmatched_scoped_duplicate_is_suggested(tmp_path: Path) -> None:
    root = case(tmp_path, "still-matched")
    ignore = root / ".trivyignore.yaml"
    ignore.write_text("""# retain header
vulnerabilities:
  # matching worker rule
  - id: DEMO-FINDING-A
  # distinct scoped rule
  - id: DEMO-FINDING-A
    paths: [elsewhere/**]
  # retain footer
""")
    output = tmp_path / "review"
    result = runner.invoke(app, arguments(root, output))
    assert result.exit_code == 1, result.output
    metadata = json.loads((output / "review.json").read_text())
    assert [r["line"] for r in metadata["removed_rules"]] == [6]
    assert "-  - id: DEMO-FINDING-A" in (output / "review.patch").read_text()
    assert "STILL_MATCHED" not in (output / "review.patch").read_text()
    verify_patch(ignore, output)


def test_stale_scan_refuses_generation(tmp_path: Path) -> None:
    root = case(tmp_path)
    output = tmp_path / "review"
    args = arguments(root, output)
    args[args.index("--now") + 1] = "2026-12-09T12:30:00Z"
    assert runner.invoke(app, args).exit_code == 2
    assert not output.exists()


def test_partial_bundle_is_not_verifiable(tmp_path: Path) -> None:
    root = case(tmp_path)
    output = tmp_path / "review"
    assert runner.invoke(app, arguments(root, output)).exit_code == 1
    (output / "review.json").unlink()
    result = runner.invoke(
        app, ["verify-patch", "--ignore", str(root / ".trivyignore.yaml"), "--bundle", str(output)]
    )
    assert result.exit_code == 2


def test_record_repetition_cannot_expand_deletions(tmp_path: Path) -> None:
    root = case(tmp_path)
    output = tmp_path / "review"
    assert runner.invoke(app, arguments(root, output)).exit_code == 1
    path = output / "review.json"
    metadata = json.loads(path.read_text())
    metadata["removed_rules"] *= 2
    path.write_text(json.dumps(metadata))
    with pytest.raises(PatchError):
        verify_patch(root / ".trivyignore.yaml", output)
