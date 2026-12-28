# Working on verysync-sidecar

## Workspace & Isolation

- Keep the primary checkout clean. Edit, build, and test only in a dedicated Orca
  worktree outside ResilioSync using its private `<worktree>/target/` (verify no
  inherited `CARGO_TARGET_DIR` or `CARGO_BUILD_BUILD_DIR` crosses worktrees).
- Do not create `.worktreeinclude`, share directories through Orca, or contact,
  stop, or alter the host's active VerySync instance.
- Do not read, write, copy, keep, or commit `.env*`, `.envrc*`, or `tools/`.
  Keep secrets out of Orca Project Secrets and terminals. Builds, agents, and
  routine tests must not access the real macOS Keychain.
- Check branch and status first. Checkpoint with
  `orca worktree set --worktree active --comment "..."` when useful, and preserve
  unique work and evidence before removing an owned worktree.

## Non-Inferable Invariants

- **One async Rust crate** runs on the caller's Tokio runtime with optional features.
  Require explicit runtime calls for engine access, download and launch.
  Our code uses `MIT OR Apache-2.0`. The engine and dependencies retain their terms.
  Keep app auth, encryption, schemas, databases, deployment roles, and host
  globals (logging, signals, exit, services, startup, firewall) outside the SDK.
- **Engine support** is pinned to official `v2.33.2`. Document `0.3.0` breaks
  in [migration-0.2-to-0.3.md](docs/public/migration-0.2-to-0.3.md) and keep
  `0.3.x` SemVer-compatible. Expose upstream defects and refusals honestly. Do not
  mask failures with security downgrades, sleeps, or doubled timeouts.
- **Safety** requires native local `Path`/`PathBuf` (`LocalAbsolutePath`
  rejects `.`, `..`, `\0`) and explicit remote `PathStyle` (no lossy conversion).
  Keep `unsafe_code = "deny"` outside reviewed `// SAFETY:` blocks in
  `src/managed/native/`. Forbid bare `unwrap()` and ordinary-error panics in
  production. Never blindly retry writes (keep `MutationOutcomeUnknown`). Mask
  sensitive output with `[REDACTED]`. Default to zero new runtime crates.
  Exact `=` pins require a reproducible compile-time ABI assertion.
- **Distribution** requires English public sources with synthetic
  examples. Preserve the fail-closed [.gitignore](.gitignore) allowlists. Keep
  [Cargo.toml](Cargo.toml) `include` consumer-only (`< 2 MiB` compressed,
  `< 8 MiB` unpacked, `< 999` members, zero governance/CI), repo drivers in
  `.github/scripts/`, `QUALITY_JOBS` names intact, and hygiene in
  [repo-hygiene.yml](.github/workflows/repo-hygiene.yml).

## Change Routing Map

| Change area | Read before changing |
| --- | --- |
| Every change, including dependencies and L1/L2 review | [engineering-craft.md](docs/agents-md-refs/engineering-craft.md) |
| Public inputs (`*Patch`, newtypes, paths, `decode`) | [API boundaries](docs/agents-md-refs/architecture-invariants.md#input-error-and-resource-contracts), [check-public-inputs.py](.github/scripts/check-public-inputs.py) |
| Public errors, `ErrorLocation`, redaction, copy | [API boundaries](docs/agents-md-refs/architecture-invariants.md#input-error-and-resource-contracts), [User-visible language](docs/agents-md-refs/architecture-invariants.md#user-visible-language), [error-handling.md](docs/public/error-handling.md), [check-error-contracts.py](.github/scripts/check-error-contracts.py) |
| Managed lifecycle, process tree, transports | [architecture-invariants.md](docs/agents-md-refs/architecture-invariants.md) |
| Engine `v2.33.2` quirks, unverified leads, `v2.34+` | [verysync-v2332-limitations.md](docs/agents-md-refs/verysync-v2332-limitations.md) |
| Tests, fixtures, ignores, merges, pushes and handoffs | [testing-and-isolation.md](docs/agents-md-refs/testing-and-isolation.md), [prepare_engine.rs](tests/fixtures/prepare_engine.rs) |
| Releases, `.crate` bounds, SemVer, public pushes | [release-and-packaging.md](docs/agents-md-refs/release-and-packaging.md) |
| Consumer setup or examples | [CONTRIBUTING.md](CONTRIBUTING.md), [README.md](README.md) |

## Verification & Evidence

Run from the worktree root in a POSIX shell. Require exit code zero.

- **Every delivery** requires guards and both Quality jobs. Guards write
  Rust 1.99.1 rustdoc JSON under `target/`.
  `python3 -B -S .github/scripts/run-fast-checks.py guards`
- **Fast feedback** uses a contract without ignores. For other targets use
  [the workflow arguments](docs/agents-md-refs/testing-and-isolation.md#test--ci-craft-rules).
  `python3 -B -S .github/scripts/run-fast-checks.py cargo -- cargo +1.99.1 test --test sync_contract --locked --offline`
- Run **workspace hygiene** with the primary checkout path.
  `python3 -B .github/scripts/check-repo-hygiene.py --check-workspace --primary-root <primary-checkout>`
- **Full Quality** follows [quality.yml](.github/workflows/quality.yml) in order
  with `export RUSTDOCFLAGS="-D warnings"` (`1.99.1` then `1.89.0`). Run
  [run-dependency-audit.py](.github/scripts/run-dependency-audit.py) online with
  private `RUNNER_TEMP` under `target/`. Offline, mark audit unrun and Quality incomplete.
- **Before committing**, inspect staged content for private inputs, machine paths
  and generated files. Stop on any finding.
- **Before every public push**, verify the public ancestor and run
  `python3 -B .github/scripts/check-repo-hygiene.py --range <verified-public-ancestor>..HEAD`.
  Stop on missing history/checker or any finding. Never bypass hooks
  with `--no-verify`. Lint exceptions need evidence and a narrow documented reason.
- **Report** the strongest evidence per operation (`1 Build passed` <
  `2 Request sent` < `3 API returned` < `4 Engine effect verified`), plus
  candidate, platform, engine, inputs, failures, skips, cleanup, and unknowns.
  Verify dispatch at level 2, status and body at level 3, and effects through
  independent isolated native checks at level 4.
  Missing prerequisites, zero cases, skips, unauthorized ignores, or unrelated
  baseline failures never pass. Stop and report unverified scope.
