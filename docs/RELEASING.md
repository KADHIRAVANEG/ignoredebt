# Source and artifact release checks

This procedure verifies local artifacts. It does not authorize publication, tags, a visibility change, or a signing identity.

```sh
uv sync --frozen --extra dev
uv run --frozen pytest
uv run --frozen ruff check src scripts tests
uv run --frozen ruff format --check src scripts tests
uv run --frozen mypy src
uv build --no-build-isolation
(cd dist && sha256sum ignoredebt-*.whl ignoredebt-*.tar.gz > SHA256SUMS && sha256sum --check SHA256SUMS)
uv venv /tmp/ignoredebt-release-check
uv pip install --python /tmp/ignoredebt-release-check/bin/python --require-hashes -r requirements/runtime.txt
uv pip install --python /tmp/ignoredebt-release-check/bin/python --no-deps dist/ignoredebt-*.whl
(cd /tmp && /tmp/ignoredebt-release-check/bin/ignoredebt --help)
uvx --from pip-audit==2.10.1 pip-audit --disable-pip --no-deps -r requirements/development.txt
```

Use an unused virtual-environment path. Build isolation is disabled intentionally: the frozen development environment contains the exact Hatchling build backend and its locked dependencies. Published wheel metadata retains compatible version ranges, so ordinary `pip install .` does not reproduce the reviewed lock. CI, the composite action, and the Docker build install hash-pinned exports before installing the project without dependency resolution.

CI retains the wheel, source archive, and SHA256SUMS as downloadable artifacts after tests pass. Checksums bind downloaded bytes only when the checksum itself is trusted; they do not authenticate a maintainer. Before publication, select an owner-controlled signing/attestation identity, generate and verify provenance with that identity, and document verification instructions. Do not substitute an ephemeral local key for release authentication.

The PyPI project-name endpoint is checked in the dated verification record. A 404 indicates no visible project at check time; it does not reserve a name or guarantee permission to publish. Recheck immediately before a separately authorized release.

Remaining gates: independent real-matrix maintainer trial, a monitored external private vulnerability-reporting route before making the project public, authenticated producer evidence if required by the deployment, and signed release artifacts. No version tag, PyPI package, container registry release, or Marketplace listing is created by these checks.
