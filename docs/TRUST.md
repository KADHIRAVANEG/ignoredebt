# Evidence and filesystem trust contract

## What the result establishes

IgnoreDebt compares rules with a caller-declared matrix of report/evidence pairs. Completeness requires every declared target to pass identity, digest, freshness, producer-profile, scanner/database consistency, and unfiltered assertions. A complete unmatched verdict is a review candidate. It does not prove remediation or establish that undeclared targets do not exist.

Stored evidence is unsigned JSON. An attacker able to replace both report and metadata can forge a consistent pair. The controlled producer checks a pinned scanner version and isolates inherited scanner configuration, but assumes a trusted executable, operating system, database source, registry transport, and runner. A version string is not binary authentication. Use the workflow's checksum-verified Trivy download and restrict evidence write access. Producer settings in imported bundles remain claims. Authenticated evidence and independent maintainer validation remain release gates.

## Stable input reads

Each evaluation captures a regular file through Linux no-follow file descriptors. Every parent directory is walked without following symlinks. Size bounds apply before and during reading. Device/inode/mode/size/mtime/ctime/link-count signatures are checked before and after the read and against the named file. Hashing, parsing, and patch generation share captured bytes. Successful evaluation rechecks the bytes and signatures of all captured inputs. Aggregate evaluation bounds are 4,096 files and 256 MiB, in addition to per-format limits.

These checks detect tested accidental replacement, concurrent modification, and same-byte rewrites. They are not a filesystem transaction across all inputs and cannot defeat a hostile kernel, privileged writer, or compromised process. A mutation after the final verification is outside the evaluated snapshot. Network filesystems and non-Linux systems are not supported by this hardened profile. Inputs using symlinked parent paths are rejected, including otherwise benign workspace aliases.

The Trivy database is streamed rather than retained in the bounded report snapshot. Its identity, metadata signature, and content digest are checked before and after scanning. Keep the database cache dedicated and immutable during a scan. This does not authenticate database origin or prevent a privileged attacker from changing and restoring database state between checks.

## Output publication

Scan and patch bundles are written into a private sibling directory (0700) with files created exclusively (0600). Files and the staging directory are fsynced before Linux `renameat2(RENAME_NOREPLACE)` publishes the complete directory. Evidence single-file outputs use an exclusive staging directory and a no-overwrite hard link. Parent directories are fsynced after publication. Existing files, directories, and dangling symlinks are never replaced. Unsupported atomic operations fail; there is no overwrite fallback.

Injected write/fsync/rename failures before publication leave no final output and remove only staging resources created by that operation. Concurrent publishers produce one complete winner. Process termination can leave a `.ignoredebt-*` staging directory; inspect it and remove it manually when no producer is running. A parent-directory fsync failure after publication can return failure with a complete destination present: inspect that destination before retrying. Atomic visibility does not guarantee storage hardware durability after power loss.

Directory descriptors bind operations to the opened parent. A privileged party moving the parent can change where the directory is reachable. Protect parent directories from concurrent writers. Patch metadata binds original, candidate, and patch bytes; verification rejects stale source files. No patch is automatically applied.
