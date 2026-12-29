# Release and packaging

## Compatibility and delivery

Document every 0.3.0 break and replacement in the
[0.2 to 0.3 migration guide](../public/migration-0.2-to-0.3.md).
Maintain SemVer compatibility throughout 0.3.x. Follow the
[API compatibility policy](../public/api-compatibility.md) and
[engineering review rubric](engineering-craft.md). Enforce data protection,
isolation, native protocols and outcome semantics at every stage.

Publish source and development history on GitHub and versioned Rust packages on
crates.io. A registry lookup cannot reserve a name. Require working Rust controls,
English documentation, runnable examples and corresponding hosted tests before
release. Reject placeholders. Document actual supported versions, platforms,
licenses, refusals and outstanding checks. Keep the [changelog](../../CHANGELOG.md)
current.

## Source and package boundaries

1. Keep the fail-closed `/*` and `/docs/*` allowlists in
   [Git ignores](../../.gitignore). Allow only reviewed public material. Exclude
   credentials, private evidence, local configuration, vendor binaries and build
   output. Inspect tracked files separately because ignores cannot remove them.
2. Limit the 0.3.x [Cargo include list](../../Cargo.toml) to consumer needs.
   Ship implementation and unit tests in `src/`, contracts and fixtures in `tests/`,
   runnable examples in `examples/`, required catalog metadata in `releases/`,
   guides in `docs/public/` and root manifests, licenses and documentation.
   Keep internal CI and test scripts (`.github/scripts/**/*.py`) and oversized metadata
   unnecessary for consumers in Git only. Put repository checks in
   `.github/scripts/`. Keep agent references outside packaged guides.
3. Together, [package compatibility](../../.github/workflows/package-compatibility.yml)
   and the [release verifier](../../.github/scripts/publish-github-release.py)
   constrain compressed size to `< 2 MiB` (2,097,152 bytes) and unpacked size to
   `< 8 MiB` (8,388,608 bytes). The project also requires `< 999` members (998 maximum).
   Both archive checks reject unapproved members and broken local links in shipped
   Markdown, including nested reference definitions and HTML links and images.
   Decoded paths must stay inside the archive, and same-file and cross-file
   fragments must match a Markdown heading or explicit HTML anchor.
   The 0.3.x archive must contain zero entries under `scripts/` or `.github/`,
   zero `docs/*.csv` inventories and no `control_loopback_capture.py`.
4. Preserve the verifier's exact `QUALITY_JOBS` names, `Format, build, lint and docs`
   and `Minimum Rust 1.89`. Keep [repository hygiene](../../.github/workflows/repo-hygiene.yml)
   separate from [Quality](../../.github/workflows/quality.yml).

Use [the compatibility driver](../../.github/scripts/check-control-candidate-compatibility.py)
with frozen `--candidate` and `--identity` for minimal, default and all features.

- For 0.3.0 use the pinned external published `0.2.0.crate` with
  `--baseline <path-to-0.2.0.crate> --baseline-identity 0.2.0 --release-type minor`.
  Reconcile patch diagnostics and rustdoc changes in both directions against
  the migration appendix. Reject missing, extra or stale mappings.
- For 0.3.x patches first pin the published `0.3.0.crate`, commit and lockfile
  checksum. Use that external archive with `--baseline-identity 0.3.0 --release-type patch`.
  Require zero breaks in every profile. Self-comparison cannot qualify.
- Keep the historical `0.1.1 -> 0.2.0` and development baseline reconciliation
  separate. Pass frozen metadata via `--identity` to `check-migration-reconciliation.py`.

Run [check-host-consumers.py](../../.github/scripts/check-host-consumers.py)
with the frozen `--candidate` and `--identity`. For 0.3.0 require C alone and
reject either host baseline flag. From 0.3.1 through 0.3.x, add
`--ci-baseline <external-0.3.0.crate>` for the pinned B+C check. Both SDKs
must pass the same five C example files, C preview input and cursor probe
with their own locks. Require 47 passes per SDK, zero skips and sandbox removal.

Run independent package consumers outside the checkout against the frozen archive. Supply checkout
scripts explicitly to the unpacked upgrade receipt consumer.

Inspect the manifest with `RUSTUP_TOOLCHAIN=1.89.0 cargo package --no-verify --locked --offline --list`.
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

Run `python3 -B .github/scripts/check-repo-hygiene.py` on the checkout. Before every
public push, identify a verified public ancestor, confirm ancestry and inspect all
outgoing commits with `python3 -B .github/scripts/check-repo-hygiene.py --range <verified-public-ancestor>..HEAD`
after replacing the placeholder. A clean tip can conceal removed private content.
Block the push on missing history, unavailable checks or findings.

Keep `.github/workflows/release-contracts.yml` read-only (`contents: read`).
Before registration on `main`, verify its path-filtered push on the approved
`ci/release/**` branch at the candidate SHA. Reject pull request evidence.
Only manual `workflow_dispatch` on `main` may publish through `release.yml`.
Scope `contents: write`, `actions: read` and `checks: read` to `publish`.
Check bounded release pages for same-tag drafts before writing. Require
GET before POST, no POST retries and canonical by-tag readback of release
fields and tag target even for existing releases.

Require [repository hygiene](../../.github/workflows/repo-hygiene.yml) to pass
tree and history leak checks, `.github/scripts/check-test-inventory.py` and the
current-tree guard `.github/scripts/check-test-hygiene.py`. Require exactly one
unconditional `Check public input and error contracts` step sharing the exported
rustdoc index between the input and error guards. The release verifier must
require every step to complete successfully. Missing, duplicate, skipped or
failed steps block release.

Verify all 61 jobs across 10 lanes. Keep the manual
[platform matrix](../../.github/workflows/platform-matrix.yml) default at
`tier=full` and still pass `-f tier=full` explicitly on the CLI. Select `core`
explicitly for debugging only.

Across nine uploads, set `retention-days` to 2 for three transfers, 3 for
`native-frozen-package` and three continuity or packet reports, and 7 for
both resource reports. Preserve retry inputs. Forbid automatic deletion and
`actions: write`. Check available storage before dispatch. If the frozen
package expires, regenerate the [engine test](../../.github/workflows/engine-tests.yml)
catalog and rerun the entire round. Never mix catalog generations.

Use [publish-github-release.py](../../.github/scripts/publish-github-release.py) `plan`
to determine Tier 0 or Tier 1. It calls [release_domains.py](../../.github/scripts/release_domains.py)
to compute release and resource input digests. Use the [native shard manifest](../../.github/native-shards.json)
for coverage. Require all six standard 64-bit native profiles, AMD64 and ARM64
on each of macOS, Linux and Windows. Supply stable metadata at dispatch.

- **Tier 1** requires fresh runs of every release job.
- **Tier 0** requires fresh Quality,
  [cross-OS contracts](../../.github/workflows/cross-os-contracts.yml), repository hygiene,
  package compatibility and `release_contracts` runs. Reuse heavy jobs only from
  a single verified ancestor with the same major and minor version and identical
  release and resource digests. If no ancestor qualifies, run those jobs afresh.

Per run, enforce `non_exempt_failures <= 2` and `non_exempt_attempts <= 3`
including final success. Exempt only proven zero-step hosted runner
non-acquisition and its exact dependent skips or matrix placeholders.
Audit mixed attempts against the [attempt rules](../public/release-checklist.md#audit-every-attempt).

## Release evidence

Follow the [release checklist](../public/release-checklist.md). Verify ownership,
publisher access, name, dependencies, licenses, distribution terms and public content.
Check formatting, lint, builds, English API docs, examples and actual installed package
behavior in a clean environment. Require applicable native effects and failure paths
on the recorded test commits. Revalidate evidence affected by changes. Report missing gates
on a prerelease and never count skipped cases as supported. After publication verify
exact-version consumption from the registry.
