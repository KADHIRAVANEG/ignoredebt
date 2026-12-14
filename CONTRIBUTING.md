# Contributing to IgnoreDebt

Start with a small issue or change describing the behavior and its evidence. Follow [SECURITY.md](SECURITY.md) for security-sensitive reports. Create one feature branch from `develop` per change. Maintainers merge verified work into `develop` for testing, promote it to showcase branch `main` after CI passes, then delete the feature branch. Do not rewrite history.

## Development setup

Use Linux, Python 3.11 or 3.12, and uv 0.13.1:

```sh
uv sync --frozen --extra dev
uv run --frozen pytest
uv run --frozen ruff check src scripts tests
uv run --frozen ruff format --check src scripts tests
uv run --frozen mypy src
uv run --frozen mypy --strict scripts/release_candidate.py
uv build --no-build-isolation
```

Dependency changes must intentionally update `pyproject.toml`, `uv.lock`, and both requirements exports. Commit the resolution and review package additions, upstream identity, advisories, and build hooks:

```sh
uv export --frozen --no-dev --no-emit-project --quiet -o requirements/runtime.txt
uv export --frozen --all-extras --no-emit-project --quiet -o requirements/development.txt
uvx --from pip-audit==2.10.1 pip-audit --disable-pip --no-deps -r requirements/development.txt
```

See [release verification](docs/RELEASING.md) for clean installation and artifact checksums. Do not commit virtual environments, credentials, private reports, or scanner caches.

## Changes and tests

Document a concrete trigger and expected verdict before changing matching or evidence semantics. Preserve conservative decisions: missing, malformed, unsupported, stale, filtered, or inconsistent evidence must never create a complete unmatched candidate. Expiry and ownership flags remain independent of vulnerability matching.

Add regression tests for new semantics and failure paths. Parser changes need malformed/bounded input cases. Filesystem changes need mutation, symlink, failure cleanup, and no-overwrite tests. Preserve exact source bytes in review patches. Extending PURL/glob semantics requires comparison with the pinned Trivy oracle, not an approximation. Synthetic fixtures must be identified; real evidence must retain producer/version/image/database provenance.

Pull requests should describe the resulting behavior, tests actually run, compatibility changes, and remaining limitations. Update the relevant contract documentation and TODO. Do not claim production certification, independent adoption, or successful live validation without recorded evidence. Package publication, repository visibility changes, signing identities, and version tags require separate release authorization.

Release-workflow changes must preserve manual invocation, exact main-commit binding, separate build/signing permissions, same-run artifact-ID selection, and the absence of publication steps. Run `tests/unit/test_release_candidate.py` and actionlint in addition to the standard checks. Do not use a mocked verifier result as evidence of actual signing.
