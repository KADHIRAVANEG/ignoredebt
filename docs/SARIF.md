# SARIF review output

`ignoredebt check --format sarif` writes SARIF 2.1.0 to stdout. Redirect it to a file when your code scanning service accepts SARIF:

```bash
ignoredebt check --ignore .trivyignore.yaml --manifest targets.yaml --format sarif > ignoredebt.sarif
```

Run from the repository root with a repository-relative `--ignore` path for source annotations. Absolute ignore paths inside the current directory are converted to relative SARIF URIs. Paths outside the current directory remain file URIs and may not produce source annotations in GitHub.

| Rule | Meaning |
| --- | --- |
| `ID001` | A rule had no match in **complete** declared scan coverage; review before removal. |
| `ID002` | Expiry, owner, or review metadata needs attention. |
| `ID003` | An incomplete or unsupported rule cannot receive a removal recommendation. |

These are maintenance review findings, not vulnerability severity assessments. They do not authorize automatic deletion. If any evidence is incomplete, `ID001` is suppressed, `reviewCandidates` is zero, exit status is 2, and the SARIF invocation records an error notification. Invalid inputs also produce valid SARIF with an error code and exit status 2. Exit status 1 means a complete evaluation found review work; 0 means a complete evaluation found none.

SARIF consumers vary in how they display invocation errors. Check the command's exit status before uploading or acting on the file. The SARIF document describes only the evaluation that produced it; it does not authenticate scan provenance.
