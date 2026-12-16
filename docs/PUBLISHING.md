# Registry publishing plan

The project is a Python CLI. PyPI is its primary package registry; an AUR recipe can install it for Arch users after a source release exists. The `npm/` package is a Node launcher for the separately installed Python CLI.

```mermaid
flowchart TD
    A[Independent maintainer trial and monitored security reporting] --> B[Choose new version and exact release commit]
    B --> C[Run signed candidate workflow]
    C --> D[Download and independently verify every signed subject]
    D --> E[Publish that version to PyPI]
    E --> F[Verify clean PyPI installation and metadata]
    F --> G[Create AUR PKGBUILD from immutable source archive]
    G --> H[Run makepkg checks and inspect package contents]
    H --> I[Submit AUR recipe]
    F --> J[Test npm launcher against published Python package]
    J --> K[Publish npm launcher]
```

## Current preflight

- The `v0.1.0` tag points to `28bd077fa37915777208d773af62e950cf9e8df0`, an older commit than current `main`. Select a new version and tag only the approved release commit. Do not reuse or move the existing tag.
- The latest independently verified signed candidate in [VERIFICATION.md](VERIFICATION.md) is bound to `4ba8a467e89ff88600cb2422906f19179f298601`. It is not a signature for later commits or a future version.
- On December 16, 2026, the `ignoredebt` name returned 404 from the PyPI and npm package endpoints, and the AUR RPC returned zero matching packages. These checks do not reserve names. Recheck at publication time.
- Arch's current `python` is 3.14.10 and `python-ruamel-yaml` is 0.19.1. A local 310-test run passed with those versions plus Arch's current Typer and packageurl-python versions. Hosted CI still covers Python 3.11 and 3.12 with the frozen 0.18.17 YAML dependency.
- The independent real-project maintainer trial and monitored security-report response path remain open. Record observed results before publication; see [MAINTAINER_TRIAL.md](MAINTAINER_TRIAL.md).

## PyPI

After the release gates pass, choose a new version in `pyproject.toml`, build from the reviewed commit, and repeat [signed candidate verification](RELEASING.md). Configure a [pending Trusted Publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/) for the exact GitHub repository and a dedicated publish workflow before the first upload. A pending publisher does not reserve the name. Keep package publishing separate from the candidate workflow; restrict the publish job to the approved commit and a protected GitHub environment. Check the built wheel and source archive with `twine check` and install the uploaded version in a clean environment after publication. Do not publish the old `v0.1.0` tag under a newly built artifact with different source bytes.

## AUR

After a source archive is published and its checksum is known, prepare an `ignoredebt` PKGBUILD using that immutable release archive. Build a wheel from source with `python-build` and install with `python-installer`, following the [Arch Python package guidelines](https://wiki.archlinux.org/title/Python_package_guidelines). Runtime dependencies are `python`, `python-typer`, `python-ruamel-yaml`, and `python-packageurl-python`; the recipe must use the archive's actual SHA-256 and declare build dependencies, including `python-hatchling`. Validate with `makepkg --verifysource`, `makepkg --nodeps` or a clean chroot with required packages installed, `namcap`, and inspection of the installed CLI. Generate `.SRCINFO` from the final recipe before submitting it to AUR. AUR submission distributes the build recipe, not a binary package.

## npm

The package in [`npm/`](../npm/) invokes `python -m ignoredebt` through Node's child process API. It does not install Python, the Python package, or Trivy. Users must install the matching PyPI package first and set `IGNOREDEBT_PYTHON` when the default `python3` does not point to that environment. Keep `npm/package.json` and `pyproject.toml` versions equal for each release. After PyPI publication, test the packed npm tarball against the published Python version and inspect `npm pack --dry-run` contents before `npm publish`. The npm package provides Linux support only, matching the documented CLI profile.
