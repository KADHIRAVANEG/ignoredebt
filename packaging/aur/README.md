# AUR release recipe

`PKGBUILD.in` is the reusable template. `PKGBUILD` and `.SRCINFO` are prepared for `0.2.0a1` using the SHA-256 of the source archive from [signed candidate run 50237374024](https://github.com/KADHIRAVANEG/ignoredebt/actions/runs/50237374024), source commit `b9a82d2bca26abbefbd94948c35fd7d64a380617`. The exact archive is now on PyPI. Do not submit the template or use `SKIP` for the checksum.

Copy the prepared `PKGBUILD` and `.SRCINFO` to a clean AUR checkout, recheck the published archive checksum against `02b5366ea426e1aa25819b684a1f97fc7d5b126e7a1351c25e532eaaa9ada215`, and run:

```sh
makepkg --verifysource
makepkg --cleanbuild
namcap PKGBUILD ignoredebt-*.pkg.tar.*
makepkg --printsrcinfo > .SRCINFO
```

Inspect the built package and installed CLI before pushing the recipe to AUR. The Python package and npm launcher use different version syntax for the same alpha: `0.2.0a1` on PyPI/AUR and `0.2.0-alpha.1` on npm. See [the publishing plan](../../docs/PUBLISHING.md).
