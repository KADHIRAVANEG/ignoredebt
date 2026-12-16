"""Validate release candidates and delegate signature verification to GitHub CLI.

Standard library only: the signing job never installs or executes candidate packages.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import tomllib
from pathlib import Path
from typing import Any

REPOSITORY = "KADHIRAVANEG/ignoredebt"
WORKFLOW = REPOSITORY + "/.github/workflows/release-candidate.yml"
REF = "refs/heads/main"
PREDICATE = "https://slsa.dev/provenance/v1"
MAX_FILE = 64 * 1024 * 1024


class CandidateError(ValueError):
    """The candidate or its execution context does not meet release policy."""


def context_from_env() -> dict[str, str]:
    """Bind the manually approved SHA to this workflow's immutable execution SHA."""
    sha = os.environ.get("GITHUB_SHA", "")
    if (
        not re.fullmatch(r"[0-9a-f]{40}", sha)
        or os.environ.get("EXPECTED_SHA") != sha
        or os.environ.get("GITHUB_REPOSITORY") != REPOSITORY
        or os.environ.get("GITHUB_REF") != REF
        or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
        or os.environ.get("GITHUB_WORKFLOW_REF") != WORKFLOW + "@" + REF
        or os.environ.get("CANDIDATE_MODE") not in {"signed", "validate-only"}
    ):
        raise CandidateError("Dispatch must select main and its exact expected commit SHA")
    run = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    if not re.fullmatch(r"[1-9][0-9]*", run) or not re.fullmatch(r"[1-9][0-9]*", attempt):
        raise CandidateError("Invalid workflow run identity")
    return {
        "repository": REPOSITORY,
        "commit": sha,
        "ref": REF,
        "workflow": WORKFLOW,
        "run_id": run,
        "run_attempt": attempt,
    }


def read_file(path: Path) -> bytes:
    """Refuse symlinks, special files, oversized files, and unstable reads."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_FILE:
            raise CandidateError("Invalid candidate file")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(MAX_FILE + 1)
        after = os.fstat(descriptor)
        named = path.stat(follow_symlinks=False)

        def signature(value: os.stat_result) -> tuple[int, ...]:
            return (
                value.st_dev,
                value.st_ino,
                value.st_size,
                value.st_mtime_ns,
                value.st_ctime_ns,
            )

        if (
            len(raw) > MAX_FILE
            or signature(before) != signature(after)
            or signature(after) != signature(named)
        ):
            raise CandidateError("Candidate changed during read")
        return raw
    finally:
        os.close(descriptor)


def distribution_names(version: str) -> tuple[str, str]:
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:rc[0-9]+)?", version):
        raise CandidateError("Unsupported candidate version")
    return f"ignoredebt-{version}-py3-none-any.whl", f"ignoredebt-{version}.tar.gz"


def canonical(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def contents(directory: Path, names: set[str]) -> dict[str, bytes]:
    if directory.is_symlink() or not directory.is_dir():
        raise CandidateError("Candidate must be a regular directory")
    if {path.name for path in directory.iterdir()} != names:
        raise CandidateError("Unexpected or missing candidate files")
    return {name: read_file(directory / name) for name in sorted(names)}


def manifest_bytes(files: dict[str, bytes], version: str, source: dict[str, str]) -> bytes:
    return canonical(
        {
            "schema_version": 1,
            "package": "ignoredebt",
            "version": version,
            "source": source,
            "files": {
                name: {"sha256": digest(raw), "size": len(raw)} for name, raw in files.items()
            },
            "notice": (
                "Build candidate; this manifest alone does not establish a signature or release."
            ),
        }
    )


def checksum_bytes(files: dict[str, bytes]) -> bytes:
    return "".join(f"{digest(raw)}  {name}\n" for name, raw in sorted(files.items())).encode()


def prepare(directory: Path, version: str, source: dict[str, str]) -> None:
    files = contents(directory, set(distribution_names(version)))
    files["candidate.json"] = manifest_bytes(files, version, source)
    with (directory / "candidate.json").open("xb") as stream:
        stream.write(files["candidate.json"])
    with (directory / "SHA256SUMS").open("xb") as stream:
        stream.write(checksum_bytes(files))
    validate(directory, version, source)


def validate(directory: Path, version: str, source: dict[str, str]) -> list[Path]:
    names = set(distribution_names(version))
    files = contents(directory, names | {"candidate.json", "SHA256SUMS"})
    distributions = {name: files[name] for name in sorted(names)}
    if files["candidate.json"] != manifest_bytes(distributions, version, source):
        raise CandidateError("Candidate manifest or distribution digest does not match this run")
    checksum_inputs = distributions | {"candidate.json": files["candidate.json"]}
    if files["SHA256SUMS"] != checksum_bytes(checksum_inputs):
        raise CandidateError("Candidate checksums do not match")
    return [directory / name for name in sorted(files)]


def validate_transfer(
    directory: Path, version: str, source: dict[str, str], expected_digest: str
) -> list[Path]:
    if not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise CandidateError("Build-job manifest digest is required")
    paths = validate(directory, version, source)
    if digest(read_file(directory / "candidate.json")) != expected_digest:
        raise CandidateError("Downloaded candidate differs from build-job manifest digest")
    return paths


def verification_command(path: Path, sha: str, bundle: Path) -> list[str]:
    return [
        "gh",
        "attestation",
        "verify",
        str(path),
        "--repo",
        REPOSITORY,
        "--signer-workflow",
        WORKFLOW,
        "--cert-identity",
        "https://github.com/" + WORKFLOW + "@" + REF,
        "--source-ref",
        REF,
        "--source-digest",
        sha,
        "--signer-digest",
        sha,
        "--cert-oidc-issuer",
        "https://token.actions.githubusercontent.com",
        "--predicate-type",
        PREDICATE,
        "--deny-self-hosted-runners",
        "--bundle",
        str(bundle),
        "--format",
        "json",
    ]


def cli_failure_detail(stderr: str | None) -> str:
    """Expose a bounded diagnostic without copying credentials into CI logs."""
    if not stderr:
        return "no GitHub CLI detail"
    redacted = re.sub(r"(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]+", "[redacted]", stderr)
    redacted = re.sub(r"Bearer\s+\S+", "Bearer [redacted]", redacted, flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", redacted).strip()[:240]


def verify_signatures(
    directory: Path,
    version: str,
    source: dict[str, str],
    bundle: Path,
    expected_digest: str,
) -> bytes:
    paths = validate_transfer(directory, version, source, expected_digest)
    # Older gh versions lack commit/ref constraints. Never silently weaken policy.
    help_text = subprocess.run(
        ["gh", "attestation", "verify", "--help"],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    ).stdout
    required = {"--source-digest", "--source-ref", "--signer-digest"}
    if not all(flag in help_text for flag in required):
        raise CandidateError("Upgrade GitHub CLI: commit/ref verification flags are required")
    results = {}
    for path in paths:
        try:
            verified = subprocess.run(
                verification_command(path, source["commit"], bundle),
                capture_output=True,
                text=True,
                check=True,
                timeout=120,
            )
        except subprocess.CalledProcessError as exc:
            raise CandidateError(
                f"GitHub CLI verification failed for {path.name}: "
                f"{cli_failure_detail(exc.stderr)}"
            ) from exc
        parsed = json.loads(verified.stdout)
        if not isinstance(parsed, list) or not parsed:
            raise CandidateError("GitHub CLI returned no verified attestations")
        results[path.name] = parsed
    # A modified copy must be rejected by the same verifier and identity policy.
    with tempfile.TemporaryDirectory(prefix="ignoredebt-tamper-") as temporary:
        changed = Path(temporary) / distribution_names(version)[0]
        changed.write_bytes(read_file(directory / changed.name) + b"\x00")
        negative = subprocess.run(
            verification_command(changed, source["commit"], bundle),
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        if negative.returncode == 0:
            raise CandidateError("Modified artifact unexpectedly passed signature verification")
    validate_transfer(directory, version, source, expected_digest)
    return canonical({"source": source, "verified": results, "tamper_rejected": True})


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command", choices=["guard", "prepare", "validate", "validate-transfer", "verify"]
    )
    parser.add_argument("--directory", type=Path, default=Path("dist"))
    parser.add_argument("--bundle", type=Path)
    args = parser.parse_args()
    try:
        source = context_from_env()
        project = Path(__file__).resolve().parents[1] / "pyproject.toml"
        version = tomllib.loads(project.read_text())["project"]["version"]
        if args.command == "prepare":
            prepare(args.directory, version, source)
        elif args.command == "validate":
            validate(args.directory, version, source)
        elif args.command == "validate-transfer":
            validate_transfer(
                args.directory, version, source, os.environ.get("EXPECTED_MANIFEST_DIGEST", "")
            )
        elif args.command == "verify":
            if args.bundle is None or os.environ["CANDIDATE_MODE"] != "signed":
                raise CandidateError("Signature verification requires signed mode and a bundle")
            print(
                verify_signatures(
                    args.directory,
                    version,
                    source,
                    args.bundle,
                    os.environ.get("EXPECTED_MANIFEST_DIGEST", ""),
                ).decode(),
                end="",
            )
            return
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        detail = str(exc) if isinstance(exc, CandidateError) else type(exc).__name__
        parser.exit(2, f"Candidate validation failed: {detail}\n")
    print("VERDICT: PASS")


if __name__ == "__main__":
    main()
