# Release and packaging

## Compatibility and delivery

Maintain SemVer compatibility from the first stable release, 0.1.0. Keep existing
calls working in compatible updates. Give breaking changes an explicit incompatible
version and migration instructions. Follow [API compatibility](../public/api-compatibility.md).
Historical alpha methods, modules, arguments, results, configuration, errors and events
had no stability guarantee or required compatibility layer. An exact alpha requirement
such as `=0.1.0-alpha.1` pins that dependency alone. Data protection, isolation, native
protocols and outcome semantics apply at every stage.

Publish source and development history on GitHub and versioned Rust packages on crates.io.
A registry lookup cannot reserve a name. Require working Rust controls, English docs,
examples and corresponding hosted tests before any initial alpha. Avoid placeholders.
Continue to the agreed full scope. Describe actual supported versions, platforms,
licenses, refusals and outstanding checks. Keep the [changelog](../../CHANGELOG.md) current.

## Source and package boundaries

1. [Git ignores](../../.gitignore) deny root and documentation entries by default.
   Allow only reviewed public material. Keep credentials, private evidence, local
   configuration, vendor binaries and build output outside source control. Check
   tracked files separately because ignore rules do not remove tracked content.
2. [Cargo include](../../Cargo.toml) selects the crate independently. Keep implementation
   and unit tests in `src/`, contracts and fixtures in `tests/`, runnable examples in
   `examples/`, catalog metadata in `releases/` and usage guides in `docs/public/`.
   Cargo ships `scripts/**/*.py`. Keep repository-only governance tools under
   `.github/scripts/` and agent references outside packaged guides.
3. The [release verifier](../../.github/scripts/publish-github-release.py) enforces
   `PACKAGE_LIMIT = 2 MiB` (2097152 bytes) and matches `QUALITY_JOBS` exactly to
   `Format, build, lint and docs` and `Minimum Rust 1.85`. Keep repository hygiene
   separate from [Quality](../../.github/workflows/quality.yml).

Inspect the manifest with `RUSTUP_TOOLCHAIN=1.85.0 cargo package --no-verify --locked --offline --list`.
This Cargo option skips compilation for inventory only. Never bypass Git hooks.
Exclude root agent files, Orca configuration and agent references. A list alone
cannot validate a release archive.

For offline verification start with a clean candidate matching the recorded commit
and tree. Check the actual archive against release metadata. Regenerate a locked
offline reference package. Require unique, equal member sets and identical normalized
`Cargo.toml`. Validate generated VCS metadata separately. Compare every other member
byte-for-byte by Git blob ID against regular files in the candidate tree, mapping
`Cargo.toml.orig` to the source manifest. Preserve feature policy.

## Public push and CI

Run `python3 .github/scripts/check-repo-hygiene.py` on the checkout. Before every
public push, identify a verified public ancestor, confirm ancestry and inspect all
outgoing commits with `python3 .github/scripts/check-repo-hygiene.py --range <verified-public-ancestor>..HEAD`
after replacing the placeholder. A clean tip can conceal removed private content.
Block the push on missing history, unavailable checks or findings.

Branches under `ci/release/**` run Quality, repository hygiene and
[package compatibility](../../.github/workflows/package-compatibility.yml).

Eight of twelve workflows provide 58 release jobs. Tier 1 runs every lane
fresh. Tier 0 keeps those three lanes fresh and permits heavy jobs from one
verified ancestor with equal release and resource digests and the same major
and minor version. Require all six v35 profiles. The native shard manifest
replaces the diagnostic catalog. Historical alpha records and the completion
table remain in Git history. Supply stable metadata at dispatch.

## Release evidence

Follow the [release checklist](../public/release-checklist.md). Verify ownership,
publisher access, name, dependencies, licenses, distribution terms and public content.
Check formatting, lint, builds, English API docs, examples and actual installed package
behavior in a clean environment. Require applicable native effects and failure paths
on the recorded test commits. Revalidate evidence affected by changes. Report missing gates
on a prerelease and never count skipped cases as supported. After publication verify
exact-version consumption from the registry.
