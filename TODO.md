# IgnoreDebt — Project TODO & Release Roadmap

## Branching Workflow
- **`main`**: Showcase / stable releases only (`v0.1.0`, etc.).
- **`develop`**: Integration and testing branch.
- **`feat/<name>` / `fix/<name>`**: All new features and bug fixes branch off `develop`, are tested, and merge back into `develop`.

---

## Completed (on `develop`)
- [x] Project skeleton (`pyproject.toml`, `src/ignoredebt/`, `tests/`).
- [x] Core domain models (`Verdict`, `IgnoreRule`, `Manifest`, `ScanEvidence`, `Finding`, `EvaluationResult`).
- [x] Safe-mode `.trivyignore.yaml` parser (`ruamel.yaml`), `targets.yaml` manifest validator, and Trivy JSON (`SchemaVersion: 2`) parser.
- [x] Evidence validation (`report_digest`, `image_digest`, `status`, `report_format`, `filtered_or_suppressed`, scan freshness).
- [x] Coverage & matching engine (`STILL_MATCHED`, `UNMATCHED_IN_SCOPE`, `INCOMPLETE`, `UNSUPPORTED`) with exit codes `0`, `1`, `2`.
- [x] Terminal, deterministic JSON, and Markdown report renderers + Typer CLI (`ignoredebt check`).
- [x] Four synthetic test fixtures (`still-matched`, `unmatched`, `incomplete`, `unsupported`) + integration tests.

---

## Phase 1: Core Hardening
- [ ] **`feat/unit-tests`**: Add comprehensive unit tests in `tests/unit/` for:
  - [ ] Stale scan detection (`completed_at` older than `max_scan_age_hours`).
  - [ ] `report_digest` mismatch and `image_digest` mismatch.
  - [ ] `filtered_or_suppressed: true` and non-`success` producer status.
  - [ ] Path traversal attempts in `targets.yaml` (`../` escaping manifest root).
  - [ ] Duplicate target names and invalid `sha256` digests.
  - [ ] Malformed JSON/YAML, oversized files, and YAML tag injection.
  - [ ] `purls` matching and duplicate rule IDs with different scopes.
  - [ ] Markdown escaping of untrusted text.
- [ ] **`feat/golden-tests`**: Add golden-output tests in `tests/golden/` for terminal, JSON, and Markdown formats.
- [ ] **`feat/evidence-generator`**: Add `ignoredebt produce` (or a standalone helper script) to wrap `trivy image --format json` and automatically generate `*.evidence.json` with exact SHA-256 digest and timestamp.

---

## Phase 2: CI/CD, Packaging & Documentation
- [ ] **`feat/ci-workflow`**: Add `.github/workflows/ci.yml`:
  - [ ] Run `pytest`, `ruff check`, and `mypy src` on every push/PR to `develop` and `main`.
  - [ ] Test clean package installation (`pip install .` / `uv`) against synthetic fixtures.
- [ ] **`feat/licensing-and-docs`**:
  - [ ] Add `LICENSE` (Apache-2.0).
  - [ ] Update `README.md` with installation instructions (`pipx install ignoredebt`) and verified CLI examples.
  - [ ] Add `docs/` covering supported Trivy versions, schemas, and troubleshooting.
  - [ ] Add `examples/` with a copy-pasteable GitHub Actions consumer workflow.
- [ ] **`feat/container-and-action`**:
  - [ ] Add `Dockerfile` for `ghcr.io/<user>/ignoredebt`.
  - [ ] Add `action.yml` for GitHub Marketplace.
  - [ ] Add `.github/workflows/release.yml` to automate PyPI + GHCR publishing on version tags (`v*`).

---

## Phase 3: Promote & Publish (`v0.1.0`)
- [ ] Verify `ignoredebt` package name availability on PyPI.
- [ ] Merge `develop` → `main` after all checks pass.
- [ ] Tag `v0.1.0` on `main`.
- [ ] Publish to **PyPI** (`ignoredebt`).
- [ ] Publish container image to **GHCR** (`ghcr.io/<user>/ignoredebt:0.1.0`).
- [ ] Publish **GitHub Action** to GitHub Marketplace.
- [ ] Publish **AUR** package (`ignoredebt` / `python-ignoredebt` `PKGBUILD`).
- [ ] Complete at least one independent external maintainer trial.

---

## Future (Post-v0.1.0)
- [ ] Additional tested Trivy scope fields (`paths`, misconfigurations, secrets).
- [ ] Bounded review-only patch generation for `.trivyignore.yaml` (bound to original file digest).
- [ ] Opt-in artifact-fetching adapter.
- [ ] Homebrew tap (`brew install`).

## Current evidence-hardening increment

The source checkout already had an MVP; current work builds on it rather than scaffolding a second application.

- [x] Reject malformed findings, duplicate JSON/YAML keys, YAML aliases/deep nesting, and empty required coverage.
- [x] Require explicit filter assertions and real scanner/database claims; reject future/naive timestamps.
- [x] Preserve real YAML source lines and mark PURL/expiry semantics unsupported pending faithful matching.
- [x] Refuse producer output overwrite; escape Markdown/terminal presentation text.
- [x] Replace design-only README with source installation and fixed-clock demo instructions.
- [ ] Verify real exported Trivy fixtures, full effective filter settings, and platform binding.
- [ ] Obtain an independent maintainer trial before a public release.

The earlier milestone checklist is historical and does not certify a package or registry publication.
