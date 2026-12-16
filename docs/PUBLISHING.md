# Registry publishing plan

The project is a Python CLI. PyPI is its primary package registry; an AUR recipe can install it for Arch users after a source release exists. The `npm/` package is a Node launcher for the separately installed Python CLI.

```mermaid
flowchart TD
    A[Confirm monitored security reporting] --> B[Choose alpha version and exact release commit]
    B --> C[Run signed candidate workflow]
    C --> D[Download and independently verify every signed subject]
    D --> E[Publish that version to PyPI]
    E --> F[Verify clean PyPI installation and metadata]
    F --> G[Create AUR PKGBUILD from immutable source archive]
    G --> H[Run makepkg checks and inspect package contents]
    H --> I[Submit AUR recipe]
    F --> J[Test npm launcher against published Python package]
    J --> K[Publish npm launcher]
    I --> L[Invite independent real-project trial]
    K --> L
    L --> M[Require trial result before stable release]
```

## Current preflight

- The `v0.1.0` tag points to `28bd077fa37915777208d773af62e950cf9e8df0`, an older commit than current `main`. The experimental candidate is version `0.2.0a1` on PyPI/AUR and `0.2.0-alpha.1` on npm. Tag only the approved release commit; do not reuse or move the existing tag.
- The latest independently verified signed candidate in [VERIFICATION.md](VERIFICATION.md) is bound to `4ba8a467e89ff88600cb2422906f19179f298601`. It is not a signature for later commits or a future version.
- On December 16, 2026, the `ignoredebt` name returned 404 from the PyPI and npm package endpoints, and the AUR RPC returned zero matching packages. These checks do not reserve names. Recheck at publication time.
- Arch's current `python` is 3.14.10 and `python-ruamel-yaml` is 0.19.1. A local 310-test run passed with those versions plus Arch's current Typer and packageurl-python versions. Hosted CI still covers Python 3.11 and 3.12 with the frozen 0.18.17 YAML dependency.
- The independent real-project maintainer trial remains open and will be sought from experimental users before any stable release. The monitored security-report response path is also unverified and must be checked before even the alpha is published. See [MAINTAINER_TRIAL.md](MAINTAINER_TRIAL.md).

To check the reporting path, use GitHub's repository **Watch → Custom → Security alerts** (or All Activity), and enable email for watched repositories in [notification settings](https://github.com/settings/notifications). Then submit a clearly labeled private test report from another account through **Security → Advisories → Report a vulnerability**, confirm the maintainer notification arrives, and reply privately. Record the date and outcome without publishing the test as a real advisory. [GitHub's notification instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository) explain the required watch and email settings.

## PyPI

For the experimental alpha, confirm reporting notifications, build from the reviewed commit, and repeat [signed candidate verification](RELEASING.md). The first PyPI upload can use a newly created API token with `uv publish` from the independently verified download; supply the token through `UV_PUBLISH_TOKEN` in the local environment, never in repository files or chat, and revoke an account-wide token after the upload. Pass only the verified wheel and source archive paths, not the manifest, checksums, or Sigstore bundle. A [pending Trusted Publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/) plus a dedicated protected publish workflow is the preferred long-term path but is not configured yet. A pending publisher does not reserve the name. Check the built wheel and source archive with `twine check` and install the uploaded version in a clean environment after publication. Do not publish the old `v0.1.0` tag under a newly built artifact with different source bytes.

## AUR

After a source archive is published and its checksum is known, render the [`PKGBUILD.in` template](../packaging/aur/PKGBUILD.in) using that immutable release archive. Build a wheel from source with `python-build` and install with `python-installer`, following the [Arch Python package guidelines](https://wiki.archlinux.org/title/Python_package_guidelines). Runtime dependencies are `python`, `python-typer`, `python-ruamel-yaml`, and `python-packageurl-python`; the recipe must use the archive's actual SHA-256 and declare build dependencies, including `python-hatchling`. Validate with `makepkg --verifysource`, `makepkg --cleanbuild` in a clean package environment, `namcap`, and inspection of the installed CLI. Generate `.SRCINFO` from the final recipe before submitting it to AUR. AUR submission distributes the build recipe, not a binary package.

## npm

The package in [`npm/`](../npm/) invokes `python -m ignoredebt` through Node's child process API. It does not install Python, the Python package, or Trivy. Users must install the matching PyPI package first and set `IGNOREDEBT_PYTHON` when the default `python3` does not point to that environment. Keep Python's PEP 440 alpha and npm's SemVer alpha versions aligned as documented above. After PyPI publication, test the packed npm tarball against the published Python version and inspect `npm pack --dry-run` contents before `npm publish --tag next` from the `joker53` account. The npm package provides Linux support only, matching the documented CLI profile.
