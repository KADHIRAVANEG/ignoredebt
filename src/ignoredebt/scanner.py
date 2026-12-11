"""Controlled, public-image Trivy producer. Images are inspected, never executed."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ignoredebt.filesystem import (
    _signature,
    open_directory,
    publish_bundle,
    stable_inputs,
    verify_inputs,
)
from ignoredebt.inputs import load_json, read_bytes
from ignoredebt.parsers.trivy_json import parse_trivy_report

LIVE_SCANNER_VERSION = "0.77.0"
PROFILE = "trivy-image-unfiltered-v1"


class ScanError(ValueError):
    """Scanning or binding could not complete safely."""


def fingerprint_file(path: Path) -> tuple[str, tuple[int, ...]]:
    """Stream large databases without following links or accepting unstable reads."""
    parent = open_directory(path.parent)
    descriptor = -1
    try:
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ScanError("Database is not a regular file")
        digest = hashlib.sha256()
        while block := os.read(descriptor, 1024 * 1024):
            digest.update(block)
        after = os.fstat(descriptor)
        named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if _signature(before) != _signature(after) or _signature(after) != _signature(named):
            raise ScanError("Database changed during hashing")
        return "sha256:" + digest.hexdigest(), _signature(after)
    finally:
        if descriptor != -1:
            os.close(descriptor)
        os.close(parent)


def hash_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(read_bytes(path, 50 * 1024 * 1024)).hexdigest()


def report_identity(path: Path) -> tuple[set[str], str]:
    data = load_json(path)
    metadata = data.get("Metadata", {}) if isinstance(data, dict) else {}
    if not isinstance(metadata, dict):
        raise ScanError("Missing report identity metadata")
    refs = metadata.get("RepoDigests", [])
    config = metadata.get("ImageConfig", {})
    if not isinstance(refs, list) or not all(isinstance(ref, str) for ref in refs):
        raise ScanError("Missing report repository digest identity")
    if not isinstance(config, dict):
        raise ScanError("Missing report platform")
    platform = f"{config.get('os', '')}/{config.get('architecture', '')}"
    return {ref.rsplit("@", 1)[-1] for ref in refs}, platform


def scan_image(image: str, output: Path, cache: Path, executable: str, platform: str) -> Path:
    """Produce a report/evidence/manifest bundle after a successful bounded scan."""
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9./:_-]*@sha256:[0-9a-f]{64}", image):
        raise ScanError("Image must use an immutable repository@sha256 digest")
    if platform not in {"linux/amd64", "linux/arm64"}:
        raise ScanError("Supported platforms: linux/amd64 and linux/arm64")
    binary = shutil.which(executable)
    if binary is None:
        raise ScanError("Trivy executable not found")
    binary = str(Path(binary).resolve())
    cache = cache.absolute()
    output = output.absolute()
    if output.exists():
        raise ScanError("Output directory must not exist")
    database = cache / "db/trivy.db"
    if not database.is_file():
        raise ScanError("Prepare the Trivy database first with image --download-db-only")
    # No inherited TRIVY_* settings, registry credentials, or user Docker configuration.
    env = {"PATH": os.defpath, "LANG": "C.UTF-8"}
    with tempfile.TemporaryDirectory(prefix="ignoredebt-scan-") as directory:
        work = Path(directory)
        env["HOME"] = str(work)
        version = subprocess.run(
            [binary, "--version"], env=env, cwd=work, capture_output=True, timeout=15, check=True
        )
        first = version.stdout.decode("utf-8").splitlines()[0]
        if first != f"Version: {LIVE_SCANNER_VERSION}":
            raise ScanError("Unsupported Trivy producer version; expected 0.77.0")
        config = work / "empty.yaml"
        config.write_text("{}\n")
        ignore = work / "empty.ignore"
        ignore.write_text("")
        report = work / "report.json"
        argv = [
            binary,
            "--cache-dir",
            str(cache),
            "--config",
            str(config),
            "image",
            "--image-src",
            "remote",
            "--platform",
            platform,
            "--scanners",
            "vuln",
            "--format",
            "json",
            "--output",
            str(report),
            "--ignorefile",
            str(ignore),
            "--severity",
            "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
            "--ignore-unfixed=false",
            "--ignore-status",
            "",
            "--vex",
            "",
            "--ignore-policy",
            "",
            "--skip-db-update",
            "--offline-scan",
            "--no-progress",
            "--timeout",
            "5m",
            image,
        ]
        database_before, database_signature = fingerprint_file(database)
        # Capture scanner logs into a temporary file; never echo their contents.
        with (work / "scan.log").open("wb") as log:
            process = subprocess.run(argv, env=env, cwd=work, stdout=log, stderr=log, timeout=330)
        if process.returncode:
            raise ScanError("Trivy scan failed; no evidence bundle was published")
        database_after, after_signature = fingerprint_file(database)
        if database_before != database_after or database_signature != after_signature:
            raise ScanError("Database changed during scanning")
        with stable_inputs():
            parse_trivy_report(report, "image")
            digests, actual_platform = report_identity(report)
            digest = image.rsplit("@", 1)[1]
            if digest not in digests or actual_platform != platform:
                raise ScanError("Report image/platform does not match requested identity")
            completed = datetime.now(UTC).isoformat()
            metadata: dict[str, Any] = {
                "image_digest": digest,
                "platform": platform,
                "report_digest": hash_file(report),
                "completed_at": completed,
                "status": "success",
                "scanner_version": f"trivy {LIVE_SCANNER_VERSION}",
                "report_format": "json",
                "db_digest": database_before,
                "filtered_or_suppressed": False,
                "producer_profile": PROFILE,
                "scan_settings": {
                    "scanners": ["vuln"],
                    "all_severities": True,
                    "ignore_unfixed": False,
                    "ignore_status": [],
                    "ignorefile": "empty",
                    "ignore_policy": "disabled",
                    "vex": [],
                    "skip_files": [],
                    "skip_dirs": [],
                    "config": "empty",
                    "environment": "isolated",
                    "offline_scan": True,
                },
            }
            manifest = {
                "schema_version": 1,
                "policy": {"max_scan_age_hours": 24},
                "targets": [
                    {
                        "name": "image",
                        "image_digest": digest,
                        "platform": platform,
                        "report": "report.json",
                        "metadata": "report.evidence.json",
                    }
                ],
            }
            verify_inputs()
            publish_bundle(
                output,
                {
                    "report.json": read_bytes(report, 50 * 1024 * 1024),
                    "report.evidence.json": (json.dumps(metadata, indent=2) + "\n").encode(),
                    "targets.yaml": (json.dumps(manifest, indent=2) + "\n").encode(),
                },
            )
    return output / "targets.yaml"
