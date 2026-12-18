# Contributing

Use Rust 1.89 or later and the locked dependency set. Start with the
[README](README.md) for usage and examples. Run these procedures
from a source checkout at the worktree root.

## Development workflow & engineering standards

From a source checkout, follow `AGENTS.md` and
`docs/agents-md-refs/engineering-craft.md`. Keep the normal path clear, share
implementations of the same contract and fix failures at their source. Preserve
independent safeguards. Never hide a native refusal with a workaround, a retry
or a longer timeout.

Keep each change small. Test observable behavior and document public interfaces,
errors and completion semantics in English. Document breaking changes in the
complete 0.1 to 0.2 migration guide for 0.2.0. Preserve SemVer compatibility
throughout 0.2.x.

Use `.github/workflows/quality.yml` from a source checkout for the exact commands
and toolchains. Run both jobs in order with `RUSTDOCFLAGS="-D warnings"`.
Quality checks builds and contracts. Engine effects require separate native
evidence on the matching platform.

## Worktree and build isolation

Keep the primary checkout clean. Check the branch and status of a separate Orca
worktree outside ResilioSync before editing. Build and test only there, using
its private `<worktree>/target/`. Never build in a synchronized directory.
Check inherited `CARGO_TARGET_DIR` and `CARGO_BUILD_BUILD_DIR` overrides. Never
point either across worktrees, share directories or create `.worktreeinclude`.

Never contact, stop or modify the host's active VerySync instance. Never read,
copy or commit any `.env` file, including `tools/.env`. Never import `.env` files
or local Keychain development credentials into Orca Project Secrets or inject
either into terminals. Agents, builds and ordinary tests must never access
real local Keychain development credentials.
Use synthetic files, dedicated executables and fresh private
state, identities, credentials and endpoints. Protect state and keys with OS
permissions and Windows DACLs.

## Running isolated engine tests

The `engine-tests` feature enables test support. Adding or building the crate
never downloads or starts an engine. Use the following scripts from a source checkout.
See `docs/agents-md-refs/testing-and-isolation.md` there for ownership checks.

On macOS, run socket fixtures in a subshell with a private short temporary
directory. The resolved path must fit in 53 bytes. A default path under
`/var/folders` can expand to 56 or 57 bytes. The wrapper checks the path
and never silently rewrites `TMPDIR`. For example, inside the subshell run
`export TMPDIR="$(mktemp -d /tmp/vs-ci.XXXXXX)"`, check that it is a real
directory with mode 0700, and remove it with `rmdir "$TMPDIR"` after cleanup.

1. Fetch locked dependencies. Set `PACKAGE` to the official v2.33.2 catalog ID
   matching your OS and CPU and `PRIVATE_PARENT` to an existing private directory.

   ```sh
   cargo +1.89.0 fetch --locked
   cargo +1.89.0 run --example prepare_engine --features engine-tests,download --locked -- --package "$PACKAGE" --parent "$PRIVATE_PARENT"
   ```

   Preparation verifies the pinned HTTPS archive size and SHA-256 and extracts
   only the executable. Use `--archive` for an existing archive with the same pin.

2. Export `VERYSYNC_TEST_BINARY` and `VERYSYNC_TEST_BINARY_SHA256` from the same
   receipt's `binary` and `binary_sha256` fields. Verify the absolute executable
   path, architecture and digest. Keep the archive digest separate.

3. Replace the placeholder with a new absolute private evidence directory.
   Run the isolated wrapper with the prepared environment.

   ```sh
   python3 -B .github/scripts/run-isolated-engine-tests.py --toolchain 1.89.0 \
     --test-target engine_control --evidence-dir "<absolute-new-private-evidence-dir>"
   ```

   The wrapper runs Cargo offline and starts a loopback proxy that rejects
   requests with HTTP 403 without forwarding them. A separate test in
   `.github/scripts/test_run_isolated_engine_tests.py`, run by `engine-tests.yml`,
   uses a loopback canary to verify that the proxy forwards neither HTTP nor
   CONNECT requests and checks that it records no credentials.
   A wrapper run alone does not run that test.
   This cannot prove OS-wide isolation. Disable discovery, trackers, relay, NAT, external
   connections, tray and startup by default. Authenticate the private socket
   or loopback endpoint and verify the generated identity before any mutation.

4. Even on failure, check cleanup with the same environment.

   ```sh
   python3 -B .github/scripts/verify-owned-processes.py check-cleanup
   ```

   This reports remaining processes at the exact executable path. Independently
   verify tree exit, released state, identity and data retention. Clean up only
   verified owned children and their private Unix process group or Windows Job.
   Never kill by name. Keep only redacted receipts in shared evidence. Exclude
   raw configurations, event payloads, keys, binaries and private traces.

Fail required gates on missing prerequisites, zero executed cases, skips or
unauthorized ignores. Record the first failure and deadline separately from
later runs. Distinguish compilation, request transmission, API response and
independently verified effects such as transferred bytes or normal shutdown.

Opt in explicitly to special fixtures. Never change the developer host, its
startup settings, firewall, browser installation or global proxy.

- For upgrades, add `--upgrade-source` to the `prepare_engine` command above
  to prepare the pinned v2.33.1 source.
  Set `VERYSYNC_TEST_UPGRADE_SOURCE_BINARY` and `VERYSYNC_TEST_UPGRADE_SOURCE_SHA256`
  separately and supply the verified v2.33.2 `VERYSYNC_TEST_ARCHIVE`. Modify only
  dedicated writable copies. Also run `check-cleanup --upgrade-source`.
  Only `upgrade_engine` may opt into official metadata forwarding. Require
  verified TLS to the fixed provider, refuse changed versions and serve only
  the size- and digest-verified local archive. Report any external traffic.
- Use only the isolated wrapper and owned opener for browser fallback. Keep
  helper state separate and verify exact process exit before removing captures.
  A captured launch cannot establish that a window opened. On Linux, require
  a disposable CI VM, a private mount namespace, verified ancestry, original UID and groups,
  zero capabilities and an environment allowlist excluding secrets. On macOS,
  deny the pinned browser candidates in a private test sandbox. On Windows,
  capture dispatch through the effective per-user ProgId and restore the original
  association. Refuse uncontrolled fallback, including uncontrolled ShellExecute.
  Verify cancellation before any observer intervention.
- Only on a disposable Linux CI VM, verify the prebuilt `host_control_engine`
  binary hash and enforce each case's environment gates before elevation.
  Raise the watch limit by one, read it back and verify restoration even on
  failure. For sleep inhibition, verify the lock during transfer and its release
  after exit. Never change a developer host.
- Use controlled fixtures or digest-pinned artifacts for blocking checks.
  Reserve live wallpaper and upgrade sources for manual `workflow_dispatch`
  diagnostics. Never require live provider availability for release.

## Actionable user-visible messages

Name the operation, affected object and observed result in plain English.
For a refusal, say "VerySync declined this sign-in." If the reply was lost,
say "Check whether you already have a session before trying again." State
what may have changed. Preserve typed errors, diagnostic chains and machine
output. Redact credentials. Test each message with synthetic data where the
reader sees it.

## Public content, unsafe scope and CI triggers

Keep the root and documentation allowlists closed by default. Review tracked
files and outgoing history. Publish only source, tests, English documentation,
CI and sanitized metadata. Exclude private plans, discussions, research,
engine archives and executables, credentials, real device identities and
business data. Download official programs only through explicit test or
application calls to pinned sources. Never download from `build.rs`.

Keep `unsafe_code = "deny"` crate-wide. Confine reviewed native process and
private-state exceptions to small modules under `src/managed/native`. Document
each unsafe block with `// SAFETY:`. Keep blocking filesystem work and process
reaping on the private owner thread. Test effects on matched native targets.

Tier 1 uses deterministic fixtures in `.github/workflows/engine-tests.yml`.
Tier 2 uses manual `upstream-live-probes.yml` dispatches for upgrade metadata,
Bing wallpaper, official tracker registration and public-CA LDAP. Record each
live result against its source and date separately from release acceptance.

For Tier 1, see `.github/workflows/engine-tests.yml`. It runs on
pull requests and manual `workflow_dispatch`. The pull request filter
`paths-ignore: ['docs/**', '**/*.md']` skips changes confined to those paths.
Merging a PR does not automatically rerun native acceptance on `main`.
Quality still runs on main pushes. For a direct change to `main`, dispatch
native acceptance manually. A missing run never counts as a pass.
