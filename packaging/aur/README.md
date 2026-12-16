# AUR release recipe

`PKGBUILD.in` is a template for the `ignoredebt` package. Its checksum marker must be replaced with the SHA-256 of the **independently verified source archive for the approved release commit**. Do not submit the template or use `SKIP` for the checksum.

After the PyPI source archive is public, copy the template to a clean AUR checkout as `PKGBUILD`, replace `__SOURCE_SHA256__` with the verified archive digest, and run:

```sh
makepkg --verifysource
makepkg --cleanbuild
namcap PKGBUILD ignoredebt-*.pkg.tar.*
makepkg --printsrcinfo > .SRCINFO
```

Inspect the built package and installed CLI before pushing the recipe to AUR. The Python package and npm launcher use different version syntax for the same alpha: `0.2.0a1` on PyPI/AUR and `0.2.0-alpha.1` on npm. See [the publishing plan](../../docs/PUBLISHING.md).
