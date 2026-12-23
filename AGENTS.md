# Working on verysync-sidecar

## Project Identity & Hard Invariants

- Build a general-purpose asynchronous Rust control library for the official VerySync engine.
  Use the caller's Tokio runtime, one crate and feature flags for optional capabilities.
- Pin engine support to `v2.33.2`. Allow explicit breaking changes in `0.2.0` only with a
  complete `0.1 → 0.2` migration guide. Maintain SemVer compatibility throughout `0.2.x`.
  Our code uses `MIT OR Apache-2.0`. The engine and dependencies retain their own terms.
- Keep application login, encryption, schemas, databases and deployment roles outside the SDK.
- Adding or compiling the dependency must never download or launch the engine.
  Require explicit runtime calls. Leave global logging, signals, process exit, system services,
  startup settings and firewall policy to the host.
- Use native `Path` and `PathBuf` operations locally and explicit target `PathStyle` remotely.
  Reject lossy conversions. Keep `unsafe_code = "deny"` except in narrowly reviewed native modules.

Use the 14 top-level entries in `src/` and the five shared foundations in
`src/internal/` indexed by the [engineering guide](docs/agents-md-refs/engineering-craft.md).
Document API changes in the [migration guide](docs/public/migration-0.1-to-0.2.md).
Prepare fixtures with [prepare_engine](tests/fixtures/prepare_engine.rs).
Keep repository drivers in `.github/scripts/`.

## Engineering Constitution

Apply the [review rubric](docs/agents-md-refs/engineering-craft.md) to every change.
No simplification may weaken any independent L1 safeguard.

1. Keep the normal path easy to follow. Never hide failures for brevity or wrap a lone
   implementation in an abstraction that adds no behavior.
2. Share one authoritative implementation wherever two or more sites enforce the same contract.
3. Give each decision one source of truth. Remove dead paths and duplicate copies with the change.
4. Validate once at the boundary. Trust typed invariants inside and never swallow errors.
5. Prefer Rust `std` and existing production dependencies. Default to zero new runtime crates.
6. Preserve redaction, link and reparse point defenses, OS permissions and DACLs, bounded reads,
   narrow unsafe scopes, isolation and honest four-level evidence. Never blindly retry writes.
7. Name behavior and retain diagnostic error chains. Require a reproducible compile-time
   ABI assertion for every exact `=` dependency pin.
8. Retire obsolete paths with migration guidance. Remove stale history, orphan IDs and ownerless shims.
9. Fix causes at the responsible boundary. Reject platform workarounds that relax checks,
   doubled timeouts and fixes that conceal native engine defects.

## Orca-Native Worktree & Isolation Rules

- Keep the primary checkout clean as the development baseline. Make every change, build and
  test in a separate Orca worktree outside ResilioSync. Check its branch and status first.
- Use only that worktree's `<worktree>/target/`. Never share build directories or point
  `CARGO_TARGET_DIR` or `CARGO_BUILD_BUILD_DIR` across worktrees. Check inherited overrides.
- Never contact, stop or change the host's active VerySync instance. Use dedicated test
  binaries, state, identities, credentials, endpoints and synthetic files. Verify ownership.
- Never create `.worktreeinclude` or share directories through Orca. Never read, copy or
  commit any `.env` file, including `tools/.env`. Never import `.env` files
  or local Keychain development credentials into Orca Project Secrets or inject
  either into terminals. Agents, builds and ordinary tests must never access
  real local Keychain development credentials.
- Record a checkpoint with `orca worktree set --worktree active --comment "..."` when useful.
  Preserve in-flight changes and unique evidence before removing an owned worktree.

## Verification Gates & Evidence Levels

Use the [Quality workflow](.github/workflows/quality.yml) as the sole source of Quality commands.
From the worktree root in a POSIX shell, run `export RUSTDOCFLAGS="-D warnings"`.
Run every verification step in workflow order for both `QUALITY_JOBS`, first
`Format, build, lint and docs` on Rust `1.99.1`, then `Minimum Rust 1.89` on Rust `1.89.0`.
The [dependency audit](.github/scripts/run-dependency-audit.py) needs network access. Set `RUNNER_TEMP`
to a private directory under this tree's `target/` or a private temporary root.
Offline, mark the audit unrun and Quality incomplete.
Run `.github/scripts/check-test-inventory.py` and `.github/scripts/check-test-hygiene.py`
under the [test and CI craft rules](docs/agents-md-refs/testing-and-isolation.md#test--ci-craft-rules).

For local hygiene, substitute the primary checkout path in
`python3 -B .github/scripts/check-repo-hygiene.py --check-workspace --primary-root <primary-checkout>`.
Before **every public push**, verify the public ancestor and substitute its commit ID in
`python3 -B .github/scripts/check-repo-hygiene.py --range <verified-public-ancestor>..HEAD`.
Stop if the checker or history is missing, or if any commit fails. Never bypass hooks with
`--no-verify` or suppress a lint without evidence and a narrowly documented reason.

Report the strongest level actually observed for each operation. Missing prerequisites, zero
test cases, skipped checks and unauthorized ignores never satisfy a required gate.

1. **Build passed** means the selected target compiled.
2. **Request sent** means the command left the client.
3. **API returned** records the status and body, including native refusals.
4. **Engine effect verified** requires independent evidence of the promised outcome.

Record the candidate, platform, engine, inputs, failures, skipped checks and cleanup.
Keep unknown effects explicit. Run isolated native tests for claims about engine behavior.

## Public Repo & Packaging Boundaries

- Write public source material and documentation in English. Use synthetic examples.
- Keep the fail-closed `/*` and `/docs/*` allowlists in [.gitignore](.gitignore).
  Check staged content and history for private inputs, local paths and generated files.
- Use the [Cargo manifest](Cargo.toml) `include` list to ship only what library consumers
  need in the `0.2.0` `.crate`. Keep governance, internal CI and test scripts and oversized
  tables unnecessary for consumers in Git only. Put repository checks in `.github/scripts/`.
- Require all three limits together. Keep the archive compressed `< 2 MiB` (2,097,152 bytes),
  unpacked `< 8 MiB` (8,388,608 bytes), and `< 999` members.
- Preserve the two Quality jobs matched by `QUALITY_JOBS` in the release verifier.
  Keep repository hygiene in [its own workflow](.github/workflows/repo-hygiene.yml).

## User-Visible Copy

1. Start with what happened and name the affected object in natural English.
2. Separate confirmed consequences from what remains uncertain, especially for data and identity.
3. Give one safe next step when needed. Keep routine success messages short.
4. Protect credentials and preserve stable interfaces, error chains and machine output.

## On-Demand Reference Map

- [Engineering constitution and review rubric](docs/agents-md-refs/engineering-craft.md)
- [Architecture and user-visible language](docs/agents-md-refs/architecture-invariants.md)
- [Fixed engine limitations and deferred evidence](docs/agents-md-refs/verysync-v2332-limitations.md)
- [Isolated testing and private inputs](docs/agents-md-refs/testing-and-isolation.md)
- [Release policy and package verification](docs/agents-md-refs/release-and-packaging.md)
- [Contributor setup and full test procedures](CONTRIBUTING.md)
- [Usage and first example](README.md)
