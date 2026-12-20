"""Release policy tests; mocked gh calls do not establish real cryptographic signing."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML

ROOT = Path(__file__).parents[2]
SPEC = importlib.util.spec_from_file_location(
    "release_candidate", ROOT / "scripts/release_candidate.py"
)
assert SPEC is not None and SPEC.loader is not None
rc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rc)
SHA = "a" * 40
VERSION = "0.2.0a2"


@pytest.fixture
def execution(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    values = {
        "GITHUB_SHA": SHA,
        "EXPECTED_SHA": SHA,
        "GITHUB_REPOSITORY": rc.REPOSITORY,
        "GITHUB_REF": rc.REF,
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_WORKFLOW_REF": rc.WORKFLOW + "@" + rc.REF,
        "GITHUB_RUN_ID": "123",
        "GITHUB_RUN_ATTEMPT": "1",
        "CANDIDATE_MODE": "signed",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    return rc.context_from_env()


@pytest.fixture
def candidate(tmp_path: Path, execution: dict[str, str]) -> Path:
    output = tmp_path / "candidate"
    output.mkdir()
    for name in rc.distribution_names(VERSION):
        (output / name).write_bytes(b"distribution bytes for " + name.encode())
    rc.prepare(output, VERSION, execution)
    return output


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("EXPECTED_SHA", "b" * 40),
        ("EXPECTED_SHA", "main"),
        ("EXPECTED_SHA", "$(touch /tmp/injected)"),
        ("GITHUB_SHA", "a" * 39),
        ("GITHUB_REPOSITORY", "attacker/ignoredebt"),
        ("GITHUB_REF", "refs/heads/develop"),
        ("GITHUB_EVENT_NAME", "pull_request_target"),
        ("GITHUB_EVENT_NAME", "push"),
        ("GITHUB_WORKFLOW_REF", rc.WORKFLOW + "@refs/heads/feature"),
        ("GITHUB_RUN_ID", "../123"),
        ("GITHUB_RUN_ATTEMPT", "0"),
        ("CANDIDATE_MODE", "publish"),
    ],
)
def test_invalid_execution_refused(
    execution: dict[str, str], monkeypatch: pytest.MonkeyPatch, key: str, value: str
) -> None:
    monkeypatch.setenv(key, value)
    with pytest.raises(rc.CandidateError):
        rc.context_from_env()


def test_validate_only_is_explicit(
    execution: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CANDIDATE_MODE", "validate-only")
    assert rc.context_from_env() == execution


def test_complete_candidate_roundtrip(candidate: Path, execution: dict[str, str]) -> None:
    files = rc.validate(candidate, VERSION, execution)
    assert len(files) == 4
    manifest = json.loads((candidate / "candidate.json").read_text())
    assert manifest["source"] == execution
    assert manifest["version"] == VERSION
    assert "signature" in manifest["notice"]


@pytest.mark.parametrize("name", [*rc.distribution_names(VERSION), "candidate.json", "SHA256SUMS"])
def test_modified_candidate_refused(candidate: Path, execution: dict[str, str], name: str) -> None:
    with (candidate / name).open("ab") as stream:
        stream.write(b"changed")
    with pytest.raises(rc.CandidateError):
        rc.validate(candidate, VERSION, execution)


@pytest.mark.parametrize("change", ["extra", "missing", "symlink", "directory", "fifo"])
def test_invalid_artifact_set_refused(
    candidate: Path, execution: dict[str, str], change: str, tmp_path: Path
) -> None:
    wheel = candidate / rc.distribution_names(VERSION)[0]
    if change == "extra":
        (candidate / "run-me.sh").write_text("malicious")
    else:
        wheel.unlink()
        if change == "symlink":
            real = tmp_path / "real"
            real.write_bytes(b"data")
            wheel.symlink_to(real)
        elif change == "directory":
            wheel.mkdir()
        elif change == "fifo":
            os.mkfifo(wheel)
    with pytest.raises((rc.CandidateError, OSError)):
        rc.validate(candidate, VERSION, execution)


@pytest.mark.parametrize("field", ["commit", "repository", "workflow", "run_id", "run_attempt"])
def test_other_source_or_run_refused(
    candidate: Path, execution: dict[str, str], field: str
) -> None:
    with pytest.raises(rc.CandidateError):
        rc.validate(candidate, VERSION, execution | {field: "substituted"})


def test_version_and_oversize_refused(
    candidate: Path, execution: dict[str, str], tmp_path: Path
) -> None:
    with pytest.raises(rc.CandidateError):
        rc.validate(candidate, "0.2.0", execution)
    with pytest.raises(rc.CandidateError):
        rc.distribution_names("../escape")
    with pytest.raises(rc.CandidateError):
        rc.distribution_names("0.2.0a1/../escape")
    huge = tmp_path / "huge"
    with huge.open("wb") as stream:
        stream.truncate(rc.MAX_FILE + 1)
    with pytest.raises(rc.CandidateError):
        rc.read_file(huge)


@pytest.mark.parametrize("version", ["0.2.0a1", "0.2.0b2", "0.2.0rc3", "0.2.0"])
def test_supported_release_versions(version: str) -> None:
    assert rc.distribution_names(version) == (
        f"ignoredebt-{version}-py3-none-any.whl",
        f"ignoredebt-{version}.tar.gz",
    )


def fake_gh(monkeypatch: pytest.MonkeyPatch, *, failure: str = "") -> list[list[str]]:
    calls: list[list[str]] = []

    def run(args: list[str], **options: Any) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if "--help" in args:
            help_text = "--source-digest --source-ref --signer-digest"
            return subprocess.CompletedProcess(args, 0, "" if failure == "old-cli" else help_text)
        is_negative = not options["check"]
        if failure == "timeout":
            raise subprocess.TimeoutExpired(args, 120)
        if failure == "signature" and not is_negative:
            raise subprocess.CalledProcessError(1, args)
        if is_negative:
            return subprocess.CompletedProcess(args, 0 if failure == "accept-tamper" else 1, "")
        return subprocess.CompletedProcess(
            args, 0, "[]" if failure == "empty" else '[{"verified":true}]'
        )

    monkeypatch.setattr(rc.subprocess, "run", run)
    return calls


def test_verifier_checks_all_subjects_and_uses_strict_identity(
    candidate: Path, execution: dict[str, str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = fake_gh(monkeypatch)
    bundle = tmp_path / "bundle.json"
    result = json.loads(
        rc.verify_signatures(
            candidate,
            VERSION,
            execution,
            bundle,
            rc.digest((candidate / "candidate.json").read_bytes()),
        )
    )
    assert result["tamper_rejected"] is True
    assert len(result["verified"]) == 4
    assert len(calls) == 6  # feature detection, four real subjects, modified-copy negative control
    for command in calls[1:]:
        assert command[command.index("--source-digest") + 1] == SHA
        assert command[command.index("--signer-digest") + 1] == SHA
        assert command[command.index("--source-ref") + 1] == rc.REF
        assert "--signer-workflow" not in command
        assert (
            command[command.index("--cert-identity") + 1]
            == "https://github.com/" + rc.WORKFLOW + "@" + rc.REF
        )
        assert command[command.index("--predicate-type") + 1] == rc.PREDICATE
        assert command[command.index("--bundle") + 1] == str(bundle)
        assert "--deny-self-hosted-runners" in command


@pytest.mark.parametrize("failure", ["old-cli", "signature", "timeout", "empty", "accept-tamper"])
def test_verifier_fails_closed(
    candidate: Path,
    execution: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    failure: str,
) -> None:
    fake_gh(monkeypatch, failure=failure)
    with pytest.raises((rc.CandidateError, subprocess.SubprocessError)):
        rc.verify_signatures(
            candidate,
            VERSION,
            execution,
            tmp_path / "bundle",
            rc.digest((candidate / "candidate.json").read_bytes()),
        )


def test_verifier_reports_redacted_cli_failure(
    candidate: Path, execution: dict[str, str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def run(args: list[str], **options: Any) -> subprocess.CompletedProcess[str]:
        if "--help" in args:
            return subprocess.CompletedProcess(
                args, 0, "--source-digest --source-ref --signer-digest"
            )
        raise subprocess.CalledProcessError(
            1, args, stderr="Error: verification failed with ghp_SecretToken1234567890"
        )

    monkeypatch.setattr(rc.subprocess, "run", run)
    with pytest.raises(rc.CandidateError, match="GitHub CLI verification failed") as error:
        rc.verify_signatures(
            candidate,
            VERSION,
            execution,
            tmp_path / "bundle",
            rc.digest((candidate / "candidate.json").read_bytes()),
        )
    assert "SecretToken" not in str(error.value)
    assert "[redacted]" in str(error.value)


def test_no_signature_attempt_for_corrupted_artifact(
    candidate: Path, execution: dict[str, str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls = fake_gh(monkeypatch)
    (candidate / "candidate.json").write_bytes(b"{}")
    with pytest.raises(rc.CandidateError):
        rc.verify_signatures(
            candidate,
            VERSION,
            execution,
            tmp_path / "bundle",
            rc.digest((candidate / "candidate.json").read_bytes()),
        )
    assert not calls


def test_cli_guard_rejects_injection_without_shell_execution(
    execution: dict[str, str], tmp_path: Path
) -> None:
    marker = tmp_path / "injected"
    result = subprocess.run(
        ["python3", str(ROOT / "scripts/release_candidate.py"), "guard"],
        env=os.environ | {"EXPECTED_SHA": f"$(touch {marker})"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert not marker.exists()


def workflow() -> dict[str, Any]:
    return YAML(typ="safe").load((ROOT / ".github/workflows/release-candidate.yml").read_text())


def test_workflow_has_no_publication_or_automatic_trigger() -> None:
    definition = workflow()
    assert set(definition["on"]) == {"workflow_dispatch"}
    assert definition["on"]["workflow_dispatch"]["inputs"]["mode"]["default"] == "signed"
    assert definition["permissions"] == {"contents": "read"}
    assert definition["concurrency"]["cancel-in-progress"] is False
    for job in definition["jobs"].values():
        permissions = job.get("permissions", definition["permissions"])
        assert permissions.get("contents") == "read"
        assert "packages" not in permissions
        assert job["runs-on"] == "ubuntu-24.04"
        assert "github.ref == 'refs/heads/main'" in job["if"]
        for step in job["steps"]:
            if "uses" in step:
                assert re_full_sha(step["uses"]), step["uses"]
            shell = step.get("run", "")
            assert "${{" not in shell  # context and inputs belong in env, never shell source
            assert not any(
                word in shell
                for word in ["gh release", "git tag", "twine", "uv publish", "docker push"]
            )
            assert "pypi-publish" not in step.get("uses", "")


def re_full_sha(action: str) -> bool:
    import re

    return re.fullmatch(r"[^@]+@[0-9a-f]{40}", action) is not None


def test_signer_cannot_run_without_successful_exact_build() -> None:
    definition = workflow()
    build, sign = definition["jobs"]["build"], definition["jobs"]["sign"]
    assert sign["needs"] == "build"
    assert "inputs.mode == 'signed'" in sign["if"]
    assert sign["permissions"] == {
        "contents": "read",
        "actions": "read",
        "id-token": "write",
        "attestations": "write",
    }
    assert "permissions" not in build
    assert any(
        "uv build --no-build-isolation --no-create-gitignore" in step.get("run", "")
        for step in build["steps"]
    )
    download = next(
        s for s in sign["steps"] if s.get("uses", "").startswith("actions/download-artifact@")
    )
    assert download["with"]["artifact-ids"] == "${{ needs.build.outputs.artifact_id }}"
    assert "run-id" not in download["with"] and "github-token" not in download["with"]
    attest = next(s for s in sign["steps"] if s.get("id") == "attest")
    assert attest["with"]["subject-path"] == "dist/*"
    assert attest["with"]["push-to-registry"] is False
    assert attest["with"]["create-storage-record"] is False
    all_steps = build["steps"] + sign["steps"]
    for checkout in [s for s in all_steps if s.get("uses", "").startswith("actions/checkout@")]:
        assert checkout["with"]["ref"] == "${{ github.sha }}"
        assert checkout["with"]["persist-credentials"] is False
    assert not any(
        "pip install" in s.get("run", "") or "uv sync" in s.get("run", "") for s in sign["steps"]
    )
    assert not any(s.get("continue-on-error") or s.get("if") == "always()" for s in sign["steps"])


def test_validate_only_cli_cannot_claim_signature_verification(
    candidate: Path, execution: dict[str, str], tmp_path: Path
) -> None:
    result = subprocess.run(
        [
            "python3",
            str(ROOT / "scripts/release_candidate.py"),
            "verify",
            "--directory",
            str(candidate),
            "--bundle",
            str(tmp_path / "missing-bundle"),
        ],
        env=os.environ | {"CANDIDATE_MODE": "validate-only"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2
    assert "VERDICT: PASS" not in result.stdout


def test_manifest_substitution_cannot_be_hidden_by_recomputed_checksums(
    candidate: Path, execution: dict[str, str]
) -> None:
    manifest = json.loads((candidate / "candidate.json").read_text())
    manifest["source"]["commit"] = "b" * 40
    (candidate / "candidate.json").write_bytes(rc.canonical(manifest))
    files = {
        name: (candidate / name).read_bytes()
        for name in [*rc.distribution_names(VERSION), "candidate.json"]
    }
    (candidate / "SHA256SUMS").write_bytes(rc.checksum_bytes(files))
    with pytest.raises(rc.CandidateError):
        rc.validate(candidate, VERSION, execution)


def test_recomputed_entire_bundle_cannot_replace_build_output(
    candidate: Path, execution: dict[str, str]
) -> None:
    original = rc.digest((candidate / "candidate.json").read_bytes())
    (candidate / "candidate.json").unlink()
    (candidate / "SHA256SUMS").unlink()
    (candidate / rc.distribution_names(VERSION)[0]).write_bytes(b"substituted wheel")
    rc.prepare(candidate, VERSION, execution)
    # Internal checksums alone agree, but the independent build-job binding rejects substitution.
    rc.validate(candidate, VERSION, execution)
    with pytest.raises(rc.CandidateError):
        rc.validate_transfer(candidate, VERSION, execution, original)


@pytest.mark.parametrize("expected", ["", "a" * 63, "A" * 64, "../manifest"])
def test_missing_or_invalid_build_output_digest_refused(
    candidate: Path, execution: dict[str, str], expected: str
) -> None:
    with pytest.raises(rc.CandidateError):
        rc.validate_transfer(candidate, VERSION, execution, expected)


def test_signing_uses_digest_directly_from_build_job_output() -> None:
    jobs = workflow()["jobs"]
    assert (
        jobs["build"]["outputs"]["manifest_digest"]
        == "${{ steps.binding.outputs.manifest_digest }}"
    )
    assert (
        jobs["sign"]["env"]["EXPECTED_MANIFEST_DIGEST"]
        == "${{ needs.build.outputs.manifest_digest }}"
    )
    before_attest = next(i for i, s in enumerate(jobs["sign"]["steps"]) if s.get("id") == "attest")
    assert any(
        s.get("run") == "python3 scripts/release_candidate.py validate-transfer"
        for s in jobs["sign"]["steps"][:before_attest]
    )
