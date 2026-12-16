# AUR release recipe

`PKGBUILD.in` is the reusable template. `PKGBUILD` and `.SRCINFO` are prepared for `0.2.0a1` using the SHA-256 of the source archive from [signed candidate run 49743619360](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/49743619360), source commit `215795ff224b520c746c8bc0d65436f3eb0316f9`. Do not submit the template or use `SKIP` for the checksum.

After the exact PyPI source archive is public, copy the prepared `PKGBUILD` and `.SRCINFO` to a clean AUR checkout, recheck the published archive checksum against `bb1da7518468add6e661fbc3d230b64e327a46bd64f80206930bcaeb0880afe1`, and run:

```sh
makepkg --verifysource
makepkg --cleanbuild
namcap PKGBUILD ignoredebt-*.pkg.tar.*
makepkg --printsrcinfo > .SRCINFO
```

Inspect the built package and installed CLI before pushing the recipe to AUR. The Python package and npm launcher use different version syntax for the same alpha: `0.2.0a1` on PyPI/AUR and `0.2.0-alpha.1` on npm. See [the publishing plan](../../docs/PUBLISHING.md).
