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

- The source tree now prepares `0.2.0a2` for PyPI and `0.2.0-alpha.2` for npm. These are **unpublished candidates** until an exact-commit signed run is independently verified and the registry uploads are completed. The committed AUR `PKGBUILD` and `.SRCINFO` deliberately remain on published `0.2.0a1-1`; only `PKGBUILD.in` has advanced to `0.2.0a2`. Generate the new AUR checksum from the verified, published `a2` source archive before replacing the live recipe.

- The `v0.1.0` tag points to `28bd077fa37915777208d773af62e950cf9e8df0`, an older commit than current `main`. The experimental candidate is version `0.2.0a1` on PyPI/AUR and `0.2.0-alpha.1` on npm. Tag only the approved release commit; do not reuse or move the existing tag.
- The latest independently verified alpha candidate in [VERIFICATION.md](VERIFICATION.md) is bound to `b9a82d2bca26abbefbd94948c35fd7d64a380617` (signed run `50237374024`). Its wheel and source archive are version `0.2.0a1`. It is not a signature for later commits or rebuilt bytes.
- On December 19, 2026, PyPI published `ignoredebt==0.2.0a1` with wheel and source hashes matching the signed candidate. npm published `ignoredebt@0.2.0-alpha.1`; its public tarball matches the prepared package, and both `next` and `latest` currently point to the alpha. [AUR `ignoredebt`](https://aur.archlinux.org/packages/ignoredebt) published version `0.2.0a1-1`; its public `PKGBUILD` and `.SRCINFO` match the reviewed files.
- Arch's current `python` is 3.14.10 and `python-ruamel-yaml` is 0.19.1. A local 310-test run passed with those versions plus Arch's current Typer and packageurl-python versions. Hosted CI still covers Python 3.11 and 3.12 with the frozen 0.18.17 YAML dependency.
- The independent real-project maintainer trial remains open and will be sought from experimental users before any stable release. The private-report email notification and maintainer response path passed a clearly labeled test on December 18; see [VERIFICATION.md](VERIFICATION.md). The experimental PyPI, npm, and AUR packages are public.

To check the reporting path, use GitHub's repository **Watch → Custom → Security alerts** (or All Activity), and enable email for watched repositories in [notification settings](https://github.com/settings/notifications). Then submit a clearly labeled private test report from another account through **Security → Advisories → Report a vulnerability**, confirm the maintainer notification arrives, and reply privately. Record the date and outcome without publishing the test as a real advisory. [GitHub's notification instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository) explain the required watch and email settings.

## PyPI

For the experimental alpha, confirm reporting notifications, build from the reviewed commit, and repeat [signed candidate verification](RELEASING.md). The first PyPI upload can use a newly created API token with `uv publish` from the independently verified download; supply the token through `UV_PUBLISH_TOKEN` in the local environment, never in repository files or chat, and revoke an account-wide token after the upload. Pass only the verified wheel and source archive paths, not the manifest, checksums, or Sigstore bundle. A [pending Trusted Publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/) plus a dedicated protected publish workflow is the preferred long-term path but is not configured yet. A pending publisher does not reserve the name. Check the built wheel and source archive with `twine check` and install the uploaded version in a clean environment after publication. Do not publish the old `v0.1.0` tag under a newly built artifact with different source bytes.

## AUR

The [prepared `PKGBUILD`](../packaging/aur/PKGBUILD) and [`.SRCINFO`](../packaging/aur/.SRCINFO) contain the independently verified alpha source-archive checksum. Build a wheel from source with `python-build` and install with `python-installer`, following the [Arch Python package guidelines](https://wiki.archlinux.org/title/Python_package_guidelines). Runtime dependencies are `python`, `python-typer`, `python-ruamel-yaml`, and `python-packageurl-python`; build dependencies include `python-hatchling`. After PyPI publication, verify the remote source checksum, build in a clean package environment, run `namcap`, and inspect the installed CLI before submitting to AUR. AUR submission distributes the build recipe, not a binary package.

## npm

The package in [`npm/`](../npm/) invokes `python -m ignoredebt` through Node's child process API. It does not install Python, the Python package, or Trivy. Users must install the matching PyPI package first and set `IGNOREDEBT_PYTHON` when the default `python3` does not point to that environment. Keep Python's PEP 440 alpha and npm's SemVer alpha versions aligned as documented above. After PyPI publication, test the packed npm tarball against the published Python version and inspect `npm pack --dry-run` contents before `npm publish --tag next` from the `joker53` account. The npm package provides Linux support only, matching the documented CLI profile.
