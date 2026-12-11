"""Linux filesystem integrity primitives: stable reads and no-replace publication."""

from __future__ import annotations

import contextlib
import ctypes
import errno
import functools
import os
import stat
import sys
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import ParamSpec, TypeVar


class InputError(ValueError):
    """An input is unreadable, unstable, special, or outside supported bounds."""


class OutputError(ValueError):
    """An output cannot be published completely without replacing existing data."""


def _path(path: Path) -> Path:
    return Path(os.path.abspath(path))


def open_directory(path: Path, *, create: bool = False) -> int:
    """Walk from / using no-follow directory descriptors, including every parent."""
    if sys.platform != "linux":
        raise InputError("Hardened filesystem operations currently require Linux")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open("/", flags)
    try:
        for part in _path(path).parts[1:]:
            if create:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(part, mode=0o700, dir_fd=descriptor)
            child = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _signature(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
        value.st_nlink,
    )


@dataclass(frozen=True)
class FileSnapshot:
    path: Path
    data: bytes
    signature: tuple[int, ...]

    @classmethod
    def capture(cls, path: Path, limit: int) -> FileSnapshot:
        parent = descriptor = -1
        try:
            path = _path(path)
            parent = open_directory(path.parent)
            descriptor = os.open(
                path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent
            )
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode):
                raise InputError("Input is not a regular file")
            if before.st_size > limit:
                raise InputError("Input exceeds size limit")
            chunks = []
            remaining = limit + 1
            while remaining:
                chunk = os.read(descriptor, min(remaining, 1024 * 1024))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            after = os.fstat(descriptor)
            named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if len(raw) > limit:
                raise InputError("Input exceeds size limit")
            if _signature(before) != _signature(after) or _signature(after) != _signature(named):
                raise InputError("Input changed during read")
            return cls(path, raw, _signature(after))
        except OSError as exc:
            raise InputError("Input is missing, unreadable, or symlinked") from exc
        finally:
            if descriptor != -1:
                os.close(descriptor)
            if parent != -1:
                os.close(parent)


class InputSnapshots:
    def __init__(self) -> None:
        self.files: dict[Path, FileSnapshot] = {}
        self.total = 0

    def read(self, path: Path, limit: int) -> bytes:
        path = _path(path)
        if path not in self.files:
            captured = FileSnapshot.capture(path, limit)
            if len(self.files) >= 4096 or self.total + len(captured.data) > 256 * 1024 * 1024:
                raise InputError("Aggregate snapshot limit exceeded")
            self.files[path] = captured
            self.total += len(captured.data)
        raw = self.files[path].data
        if len(raw) > limit:
            raise InputError("Input exceeds size limit")
        return raw

    def verify(self) -> None:
        for captured in self.files.values():
            current = FileSnapshot.capture(captured.path, len(captured.data))
            if current.signature != captured.signature or current.data != captured.data:
                raise InputError("An evaluated input changed")


_active: ContextVar[InputSnapshots | None] = ContextVar("ignoredebt_inputs", default=None)


def read_bytes(path: Path, limit: int) -> bytes:
    active = _active.get()
    return (
        active.read(path, limit) if active is not None else FileSnapshot.capture(path, limit).data
    )


def verify_inputs() -> None:
    active = _active.get()
    if active is not None:
        active.verify()


@contextlib.contextmanager
def stable_inputs() -> Iterator[None]:
    if _active.get() is not None:
        yield
        return
    token = _active.set(InputSnapshots())
    try:
        yield
        verify_inputs()
    finally:
        _active.reset(token)


P = ParamSpec("P")
R = TypeVar("R")


def snapshot_inputs(function: Callable[P, R]) -> Callable[P, R]:
    @functools.wraps(function)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        with stable_inputs():
            return function(*args, **kwargs)

    return wrapper


def _rename_new(parent: int, source: str, destination: str) -> None:
    """Atomic, same-filesystem directory publication with RENAME_NOREPLACE."""
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    if rename is None:
        raise OutputError("Atomic no-replace rename is unavailable")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(parent, os.fsencode(source), parent, os.fsencode(destination), 1) != 0:
        number = ctypes.get_errno()
        if number == errno.EEXIST:
            raise FileExistsError("Output already exists")
        raise OutputError("Atomic no-replace publication failed")


def _write_at(directory: int, name: str, raw: bytes) -> None:
    descriptor = os.open(
        name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
        dir_fd=directory,
    )
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def publish_bundle(output: Path, files: Mapping[str, bytes]) -> None:
    """Publish all files together; a competing destination is never overwritten."""
    if not files or any(
        not name or Path(name).name != name or name in {".", ".."} for name in files
    ):
        raise OutputError("Invalid bundle filenames")
    parent = open_directory(output.parent, create=True)
    staging = ".ignoredebt-" + uuid.uuid4().hex
    stage = -1
    renamed = False
    created = False
    try:
        os.mkdir(staging, mode=0o700, dir_fd=parent)
        created = True
        stage = os.open(staging, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        for name, raw in files.items():
            _write_at(stage, name, raw)
        os.fsync(stage)
        _rename_new(parent, staging, output.name)
        renamed = True
        os.fsync(parent)
    finally:
        if stage != -1:
            if not renamed:
                for name in files:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(name, dir_fd=stage)
            os.close(stage)
        if created and not renamed:
            with contextlib.suppress(FileNotFoundError):
                os.rmdir(staging, dir_fd=parent)
        os.close(parent)


def publish_file(output: Path, raw: bytes) -> None:
    """Atomic single-file no-overwrite publication by hard link, not replacement."""
    parent = open_directory(output.parent, create=True)
    temporary = ".ignoredebt-" + uuid.uuid4().hex
    stage = -1
    created = False
    try:
        os.mkdir(temporary, mode=0o700, dir_fd=parent)
        created = True
        stage = os.open(temporary, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        _write_at(stage, "payload", raw)
        os.fsync(stage)
        os.link("payload", output.name, src_dir_fd=stage, dst_dir_fd=parent, follow_symlinks=False)
        os.fsync(parent)
    finally:
        if stage != -1:
            with contextlib.suppress(FileNotFoundError):
                os.unlink("payload", dir_fd=stage)
            os.close(stage)
        if created:
            with contextlib.suppress(FileNotFoundError):
                os.rmdir(temporary, dir_fd=parent)
        os.close(parent)
