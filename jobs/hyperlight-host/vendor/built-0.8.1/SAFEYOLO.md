# Git metadata with git2 0.22

Source: the MIT-licensed crates.io `built` 0.8.1 package,
upstream commit `a3a4c9dad1787182b0340de38fc4742ffccc1a87`.
The published archive SHA-256 is
`5c0e531d93d39c34eef561e929e8a7f86d77a5af08aac4f6d6e39976c51858e9`.
The library, tests, manifests, README, license and source provenance are retained.
The upstream lockfile, changelog and repository automation are omitted.
Consumers use their own maintained lockfiles.
Repository hooks normalize one documentation comment's trailing whitespace
and the final newline in the source provenance file.

Both manifests change only the optional `git2` constraint from 0.21 to 0.22
to select the patched version for RUSTSEC-2026-0706. Library behavior is
unchanged. Hyperlight's build script retains the `build-metadata` and `git2`
features. Its package, compiler, target, profile and available Git metadata
remain enabled. This patch adds no runtime dependency to the SafeYolo helper.
