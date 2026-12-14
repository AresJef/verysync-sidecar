# Working on verysync-sidecar

## Project Identity & Hard Invariants

- Build a general-purpose asynchronous Rust control library for the official VerySync engine.
  Use the caller's Tokio runtime, one crate and feature flags for optional capabilities.
- Pin engine support to `v2.33.2`. Maintain stable SemVer contracts from `0.1.0` onward.
  Our code uses `MIT OR Apache-2.0`. The engine has separate distribution terms.
- Keep application login, encryption, schemas, databases and deployment roles outside the SDK.
- Adding or compiling the dependency must never download or launch the engine.
  Require explicit runtime calls. Leave global logging, signals, process exit, system services,
  startup settings and firewall policy to the host.
- Use native `Path` and `PathBuf` operations locally and explicit target `PathStyle` remotely.
  Reject lossy conversions. Keep `unsafe_code = "deny"` except in narrowly reviewed native modules.

## Orca-Native Worktree & Isolation Rules

- Keep the primary checkout clean as the development baseline. Make every change, build and
  test in a separate Orca worktree outside ResilioSync. Check its branch and status first.
- Use only that worktree's `<worktree>/target/`. Never share build directories or point
  `CARGO_TARGET_DIR` or `CARGO_BUILD_BUILD_DIR` across worktrees. Check inherited overrides.
- Never contact, stop or change the host's active VerySync instance. Use dedicated test
  binaries, state, identities, credentials, endpoints and synthetic files. Verify ownership.
- Never create `.worktreeinclude` or share directories through Orca. Never read, copy or
  commit `tools/.env`. Never import it into Orca Project Secrets or inject it into terminals.
- Record a checkpoint with `orca worktree set --worktree active --comment "..."` when useful.
  Preserve in-flight changes and unique evidence before removing an owned worktree.

## Verification Gates & Evidence Levels

Run the [Quality workflow](.github/workflows/quality.yml) checks from the worktree root.
The following commands use a POSIX shell. Keep documentation warnings fatal throughout.

```sh
export RUSTDOCFLAGS="-D warnings"
cargo +1.99.1 fmt --all -- --check
cargo +1.99.1 check --lib --locked
cargo +1.99.1 check --all-targets --locked
cargo +1.99.1 test --lib --test client_contract --test transport_contract --test managed_contract --test events_contract --test devices_contract --test invitations_contract --test network_contract --test sync_observation_contract --test releases --locked
cargo +1.99.1 test --features download --lib --test download --test cache --locked
cargo +1.99.1 clippy --all-targets --all-features --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo +1.99.1 doc --no-deps --all-features --locked
cargo +1.99.1 test --doc --features download --locked
python3 scripts/run-dependency-audit.py --toolchain 1.99.1
cargo +1.85.0 check --lib --no-default-features --locked
cargo +1.85.0 check --all-targets --locked
cargo +1.85.0 test --lib --test client_contract --test transport_contract --test managed_contract --test events_contract --test devices_contract --test invitations_contract --test network_contract --test sync_observation_contract --test releases --locked
cargo +1.85.0 test --no-default-features --lib --test client_contract --test transport_contract --test managed_contract --test events_contract --test devices_contract --test invitations_contract --test network_contract --test sync_observation_contract --test releases --locked
cargo +1.85.0 test --features download --lib --test download --test cache --locked
cargo +1.85.0 test --doc --features download --locked
python3 .github/scripts/check-repo-hygiene.py
```

Before **every public push**, verify the public ancestor and substitute its commit ID in
`python3 .github/scripts/check-repo-hygiene.py --range <verified-public-ancestor>..HEAD`.
Stop if the checker or history is missing, or if any commit fails. Never bypass hooks with
`--no-verify` or suppress a lint without evidence and a narrowly documented reason.

Report the strongest level actually observed for each operation.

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
- The [Cargo manifest](Cargo.toml) has a separate `include` list. Keep governance outside
  the crate. Put repository-only checks in `.github/scripts/` because Cargo ships Python
  files under `scripts/`. Keep the archive within `PACKAGE_LIMIT = 2 MiB`.
- Preserve the two Quality jobs matched by `QUALITY_JOBS` in the release verifier.
  Keep repository hygiene in its own workflow.

## User-Visible Copy

1. Start with what happened and name the affected object in natural English.
2. Separate confirmed consequences from what remains uncertain, especially for data and identity.
3. Give one safe next step when needed. Keep routine success messages short.
4. Protect credentials and preserve stable interfaces, error chains and machine output.

## On-Demand Reference Map

- [Architecture and user-visible language](docs/agents-md-refs/architecture-invariants.md)
- [Fixed engine limitations and deferred evidence](docs/agents-md-refs/verysync-v2332-limitations.md)
- [Isolated testing and private inputs](docs/agents-md-refs/testing-and-isolation.md)
- [Release policy and package verification](docs/agents-md-refs/release-and-packaging.md)
- [Contributor setup and full test procedures](CONTRIBUTING.md)
- [Usage and first example](README.md)
