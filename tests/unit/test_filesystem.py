"""Fault injection for stable inputs and complete, no-overwrite publication."""

import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

from ignoredebt import filesystem as fs


def test_snapshot_caches_bytes_and_rejects_later_change(tmp_path: Path) -> None:
    source = tmp_path / "input"
    source.write_bytes(b"original")
    with pytest.raises(fs.InputError), fs.stable_inputs():
        assert fs.read_bytes(source, 100) == b"original"
        source.write_bytes(b"changed!")
        assert fs.read_bytes(source, 100) == b"original"
    assert fs.read_bytes(source, 100) == b"changed!"


@pytest.mark.parametrize("replacement", [False, True])
def test_identical_bytes_do_not_hide_rewrite(tmp_path: Path, replacement: bool) -> None:
    source = tmp_path / "input"
    source.write_bytes(b"original")
    with pytest.raises(fs.InputError), fs.stable_inputs():
        fs.read_bytes(source, 100)
        if replacement:
            other = tmp_path / "other"
            other.write_bytes(b"original")
            other.replace(source)
        else:
            source.write_bytes(b"different")
            source.write_bytes(b"original")


@pytest.mark.parametrize("kind", ["leaf", "parent", "fifo", "directory"])
def test_special_inputs_rejected(tmp_path: Path, kind: str) -> None:
    real = tmp_path / "real"
    real.mkdir()
    source = real / "input"
    source.write_bytes(b"data")
    candidate = tmp_path / "candidate"
    if kind == "leaf":
        candidate.symlink_to(source)
    elif kind == "parent":
        candidate.symlink_to(real, target_is_directory=True)
        candidate = candidate / "input"
    elif kind == "fifo":
        os.mkfifo(candidate)
    else:
        candidate.mkdir()
    with pytest.raises(fs.InputError):
        fs.read_bytes(candidate, 100)


def test_mutation_during_read_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "input"
    source.write_bytes(b"original")
    read = os.read

    def mutate(fd: int, size: int) -> bytes:
        result = read(fd, size)
        if result:
            source.write_bytes(b"changed!")
        return result

    monkeypatch.setattr(os, "read", mutate)
    with pytest.raises(fs.InputError, match="changed during read"):
        fs.read_bytes(source, 100)


def test_nested_context_and_smaller_limit(tmp_path: Path) -> None:
    source = tmp_path / "input"
    source.write_bytes(b"abc")
    with fs.stable_inputs():
        fs.read_bytes(source, 3)
        with fs.stable_inputs(), pytest.raises(fs.InputError, match="size limit"):
            fs.read_bytes(source, 2)


@pytest.mark.parametrize("single", [False, True])
@pytest.mark.parametrize("fault", ["write", "fsync"])
def test_failure_cleans_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, single: bool, fault: str
) -> None:
    output = tmp_path / "output"

    def fail(*args: object) -> None:
        raise OSError("injected failure")

    monkeypatch.setattr(
        fs if fault == "write" else os, "_write_at" if fault == "write" else "fsync", fail
    )
    with pytest.raises(OSError, match="injected"):
        if single:
            fs.publish_file(output, b"complete")
        else:
            fs.publish_bundle(output, {"one": b"complete", "two": b"also complete"})
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("single", [False, True])
@pytest.mark.parametrize("existing", ["file", "directory", "symlink"])
def test_outputs_never_replace_existing(tmp_path: Path, single: bool, existing: str) -> None:
    output = tmp_path / "output"
    if existing == "file":
        output.write_bytes(b"keep")
    elif existing == "directory":
        output.mkdir()
        (output / "marker").write_bytes(b"keep")
    else:
        output.symlink_to(tmp_path / "absent")
    with pytest.raises((OSError, fs.OutputError)):
        if single:
            fs.publish_file(output, b"new")
        else:
            fs.publish_bundle(output, {"one": b"new"})
    assert output.is_symlink() if existing == "symlink" else output.exists()
    if existing == "file":
        assert output.read_bytes() == b"keep"
    elif existing == "directory":
        assert (output / "marker").read_bytes() == b"keep"
    assert not list(tmp_path.glob(".ignoredebt-*"))


@pytest.mark.parametrize("single", [False, True])
def test_concurrent_publication_has_one_complete_winner(tmp_path: Path, single: bool) -> None:
    output = tmp_path / "output"

    def publish(value: bytes) -> bool:
        try:
            if single:
                fs.publish_file(output, value)
            else:
                fs.publish_bundle(output, {"one": value, "two": value})
            return True
        except FileExistsError:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(publish, [b"a" * 100000, b"b" * 100000])) == [False, True]
    if single:
        assert output.read_bytes() in [b"a" * 100000, b"b" * 100000]
    else:
        assert (output / "one").read_bytes() == (output / "two").read_bytes()
        assert output.stat().st_mode & 0o777 == 0o700
        assert (output / "one").stat().st_mode & 0o777 == 0o600
    assert not list(tmp_path.glob(".ignoredebt-*"))


@pytest.mark.parametrize("single", [False, True])
def test_staging_collision_does_not_delete_foreign_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, single: bool
) -> None:
    foreign = tmp_path / ".ignoredebt-collision"
    foreign.mkdir()
    monkeypatch.setattr(fs.uuid, "uuid4", lambda: SimpleNamespace(hex="collision"))
    with pytest.raises(FileExistsError):
        if single:
            fs.publish_file(tmp_path / "output", b"data")
        else:
            fs.publish_bundle(tmp_path / "output", {"one": b"data"})
    assert foreign.is_dir()


def test_competitor_created_before_rename_survives(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rename = fs._rename_new
    output = tmp_path / "output"

    def race(parent: int, source: str, destination: str) -> None:
        output.mkdir()
        (output / "marker").write_bytes(b"keep")
        rename(parent, source, destination)

    monkeypatch.setattr(fs, "_rename_new", race)
    with pytest.raises(FileExistsError):
        fs.publish_bundle(output, {"one": b"data"})
    assert (output / "marker").read_bytes() == b"keep"
    assert not list(tmp_path.glob(".ignoredebt-*"))


@pytest.mark.parametrize("name", ["", "..", "../escape", "/absolute", "nested/file"])
def test_invalid_bundle_names(tmp_path: Path, name: str) -> None:
    with pytest.raises(fs.OutputError):
        fs.publish_bundle(tmp_path / "output", {name: b"data"})


def test_second_file_write_failure_leaves_no_partial_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write = fs._write_at

    def fail_second(directory: int, name: str, raw: bytes) -> None:
        if name == "two":
            raise OSError("second file")
        write(directory, name, raw)
        assert not (tmp_path / "output").exists()

    monkeypatch.setattr(fs, "_write_at", fail_second)
    with pytest.raises(OSError):
        fs.publish_bundle(tmp_path / "output", {"one": b"one", "two": b"two"})
    assert list(tmp_path.iterdir()) == []


def test_unsupported_rename_has_no_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unavailable(*args: object) -> None:
        raise fs.OutputError("unavailable")

    monkeypatch.setattr(fs, "_rename_new", unavailable)
    with pytest.raises(fs.OutputError):
        fs.publish_bundle(tmp_path / "output", {"one": b"data"})
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("single", [False, True])
def test_symlink_parent_output_rejected(tmp_path: Path, single: bool) -> None:
    real = tmp_path / "real"
    real.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    with pytest.raises(OSError):
        if single:
            fs.publish_file(alias / "output", b"data")
        else:
            fs.publish_bundle(alias / "output", {"one": b"data"})
    assert list(real.iterdir()) == []


def test_aggregate_file_count_bound(tmp_path: Path) -> None:
    store = fs.InputSnapshots()
    source = tmp_path / "input"
    source.write_bytes(b"a")
    original = fs.FileSnapshot.capture(source, 1)
    store.files = {tmp_path / str(index): original for index in range(4096)}
    with pytest.raises(fs.InputError, match="Aggregate"):
        store.read(source, 1)


def test_aggregate_byte_bound(tmp_path: Path) -> None:
    source = tmp_path / "input"
    source.write_bytes(b"a")
    store = fs.InputSnapshots()
    store.total = 256 * 1024 * 1024
    with pytest.raises(fs.InputError, match="Aggregate"):
        store.read(source, 1)


def test_context_resets_after_exception(tmp_path: Path) -> None:
    source = tmp_path / "input"
    source.write_bytes(b"a")
    with pytest.raises(RuntimeError), fs.stable_inputs():
        fs.read_bytes(source, 1)
        raise RuntimeError("stop")
    source.write_bytes(b"b")
    with fs.stable_inputs():
        assert fs.read_bytes(source, 1) == b"b"


def test_failure_after_publication_leaves_complete_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sync = os.fsync
    calls = 0

    def fail_parent(fd: int) -> None:
        nonlocal calls
        calls += 1
        if calls == 3:
            raise OSError("parent fsync")
        sync(fd)

    monkeypatch.setattr(os, "fsync", fail_parent)
    output = tmp_path / "output"
    with pytest.raises(OSError, match="parent fsync"):
        fs.publish_bundle(output, {"one": b"complete"})
    assert (output / "one").read_bytes() == b"complete"
    assert not list(tmp_path.glob(".ignoredebt-*"))


def test_check_emits_no_success_report_after_source_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil

    from typer.testing import CliRunner

    from ignoredebt import cli

    fixture = Path(__file__).parents[1] / "fixtures/still-matched"
    target = tmp_path / "case"
    shutil.copytree(fixture, target)
    evaluate = cli.evaluate_rules

    def mutate(*args: object, **kwargs: object) -> object:
        result = evaluate(*args, **kwargs)
        (target / ".trivyignore.yaml").write_text("vulnerabilities: []\n")
        return result

    monkeypatch.setattr(cli, "evaluate_rules", mutate)
    result = CliRunner().invoke(
        cli.app,
        [
            "check",
            "--ignore",
            str(target / ".trivyignore.yaml"),
            "--manifest",
            str(target / "targets.yaml"),
            "--now",
            "2026-12-05T12:30:00Z",
            "--format",
            "json",
        ],
    )
    assert result.exit_code == 2
    assert json.loads(result.stdout)["code"] == "evaluation_failed"
    assert '"schema_version"' not in result.output
