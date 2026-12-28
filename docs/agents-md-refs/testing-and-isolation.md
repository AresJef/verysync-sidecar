Aligned with: test-craft v1.0.0

# Testing and isolation

## Worktree and fixture ownership

Apply [workspace isolation](../../AGENTS.md#workspace--isolation). Record the
baseline, owner, task, exact paths, artifacts and cleanup conditions. Remove
only known inactive paths after preserving unique evidence. Retain anything
with uncertain ownership.

Before merging into or pushing to `main`, preserve in-flight work and verify GitHub.
Repeat the comparison at handoff. Record the primary checkout's branch, package
version and commit SHA. Compare them
with the current commit and package version on GitHub's `main` using read-only checks.
A cached `origin/main` cannot establish the live value. Report differences and anything
you could not verify separately.

For a read-only review, leave the original workspace unchanged and report the exact
commit SHA reviewed. Do not sync, switch branches or push.

Use an architecture-matched
digest-pinned private binary, new persistent state, identity, keys, endpoints and synthetic data
for each test instance. Verify ownership before any process operation. Never kill by name.

## Engine tests

The `prepare_engine` example lives in `tests/fixtures/prepare_engine.rs`.
Set `VERYSYNC_TEST_SCRIPTS_DIR` to the absolute checkout path of `.github/scripts/`
when testing an unpacked crate.

1. Follow the [fixture instructions](../../CONTRIBUTING.md). Select the exact v2.33.2
   catalog package. Run `cargo +1.89.0 run --example prepare_engine --features engine-tests,download --locked -- --package "$PACKAGE" --parent "$PRIVATE_PARENT"`
   with a private parent. The helper verifies the pinned HTTPS archive size and SHA-256
   and extracts only the executable. A verified local archive may be supplied with
   `--archive`. Preparation alone launches nothing.
2. Explicitly set `VERYSYNC_TEST_BINARY` and `VERYSYNC_TEST_BINARY_SHA256` from the
   same preparation receipt. Verify path, digest and architecture before launch.
   Choose a new private absolute evidence directory and fetch locked dependencies.
3. Run `python3 -B .github/scripts/run-isolated-engine-tests.py --toolchain 1.89.0 --test-target engine_control --evidence-dir "$EVIDENCE_DIR"`.
   Select the actual target and mechanism for other cases. Keep the default
   HTTP 403 loopback proxy. Enable only the selected driver's explicit routes.
   Preserve the separate unit test in
   `.github/scripts/test_run_isolated_engine_tests.py` that checks HTTP and CONNECT
   against a loopback canary and verifies that proxy records omit credentials.
   Verify expected test names, counts and effects.
4. Even after failure, run `python3 -B .github/scripts/verify-owned-processes.py check-cleanup` with
   the same fixture variables. Check any separate upgrade source with `--upgrade-source`.
   This reports remaining processes at the exact path. Independently verify tree exit,
   released state, identity and data retention. Keep failures and retries separate.
   Publish only redacted receipts. Keep binaries, state and raw traces private.

Disable startup, tray, discovery, trackers, relays and NAT by default. Isolate child
profiles, caches and temporary files. On macOS deny non-loopback traffic and writes
outside the fixture for engines and helpers. Verify exact-image absence outside the
owned group. Signal a Unix group only while its matching unreaped root reserves
the ID. On Windows assign suspended children to a private kill-on-close Job before
resuming. Require normal exit without force and test panic cleanup separately.
Check owner/System DACLs on state, configuration and keys. Reject extra readers.

Require explicit opt-in for special fixtures. Modify only dedicated upgrade copies.
Require an owned browser opener in a private macOS test sandbox, a private mount
namespace on a disposable Linux CI VM (drop privileges and all capabilities before
running Cargo or SDK code), or controlled capture through the effective per-user
Windows ProgId with restoration of the original association. Reject uncontrolled
fallback, including uncontrolled ShellExecute, and verify actor exit before cleanup.
Only on a disposable isolated Linux CI VM, verify the prebuilt `host_control_engine`
binary hash and enforce per-case opt-ins in an allowlisted environment before
elevation. Raise the watch limit by one, read it back and verify restoration of
the original value even on failure. Verify sleep inhibition during transfer and
release after exit. Never change the developer host.

## Test & CI Craft Rules

Apply the [engineering review rubric](engineering-craft.md) and reuse the
[shared test primitives](engineering-craft.md#shared-test-primitives).

Test public behavior, concrete risks and failure boundaries. Merge equivalent
cases and choose the lightest sufficient layer. Prefer offline units or loopback
contracts when native effects are irrelevant. Pair valid and invalid inputs,
assert exact error classifications and redaction, and preserve the first failure.
Synchronize async tests on explicit observable conditions with deadlines.
Timers may pace bounded probes. Elapsed time alone never proves readiness.

### Fast checks from the worktree root

Use Python 3.11 or later. The local commands below share the checks and result
verifiers used by [repository hygiene](../../.github/workflows/repo-hygiene.yml),
[Quality](../../.github/workflows/quality.yml) and
[cross-OS contracts](../../.github/workflows/cross-os-contracts.yml).

- `python3 -B -S .github/scripts/run-fast-checks.py guards` runs six steps in order.
  Run only in the dedicated worktree, never the primary checkout. Rust 1.99.1
  writes rustdoc data to `<worktree>/target/public-inputs-rustdoc`.
  1. `check-test-hygiene.py` checks current test sources.
  2. `check-test-inventory.py` reconciles targets, callers and ignores.
  3. `check-repo-hygiene.py` checks the public tree.
  4. `check-public-inputs.py --export-index` builds a temporary public API index.
  5. `check-error-contracts.py --index` checks the same index.
  6. `run-python-tests.py` runs the standard-library suite.

  To isolate the last step, run `python3 -B -S .github/scripts/run-python-tests.py --start-dir .github/scripts --pattern 'test_*.py' -v`.
  Inspect actual passes, skips and expected failures. Only use
  `--allow-platform-skips` where the workflow and runner register the platform,
  case and reason.
- `python3 -B -S .github/scripts/run-fast-checks.py cargo -- cargo +1.99.1 test --test sync_contract --locked --offline`
  checks one target. For targets with ignores or fixed cases, copy all applicable
  `--allow-ignored`, `--expect-test` and `--expect-passed` arguments from their
  workflow before `--`. Match its features, helper names and test filters.
- After fetching locked dependencies, run
  `python3 -B -S .github/scripts/run-fast-checks.py local` for guards and both
  toolchains' offline Quality tests. Use `--toolchain 1.89.0` for an MSRV-only
  iteration. Complete Quality separately, including the networked audit.
- Run `python3 -B -S .github/scripts/run-fast-checks.py hosts --baseline <external-0.2.0.crate>`
  with the published archive outside the checkout and its locked dependencies cached.
  This uses Rust 1.89.0 by default. Add the same `--baseline` to `local` to run it
  once after the selected toolchains. Plain `local` needs no archive.
  `check-host-consumers.py` verifies the pin and builds offline. The local baseline
  command checks B alone. CI pairs the published baseline B with frozen candidate
  C for `PAIRED_CANDIDATES = {"0.2.0", "0.3.0"}`. For 0.3.0, `--candidate-only`
  checks only frozen C during editing. B still reuses newer examples and needs
  a separate fix. Do not claim 0.2.0 consumer parity until B passes independently.
  `host_consumer_probe/managed_host.rs` simulates the managed process on loopback.
  These checks provide no evidence of official engine effects.
- Optional fixture tests under `.github/scripts/venv_tests/` use a dedicated
  virtual environment per driver. Follow the [native setup](../../.github/actions/prepare-native-shard/action.yml)
  for LDAP and management TLS or [production continuity](../../.github/workflows/production-continuity.yml)
  for resource sampling. Use that interpreter without `-S` with
  `.github/scripts/run-python-tests.py --start-dir .github/scripts/venv_tests --pattern <driver-test-file>`.
  A selected driver requires its dependencies and actual test passes.

Start offline runs without inherited fixture overrides. The `local` command
clears child selectors for launcher, cache, staging and receipt fixtures and
the packaged preview and reopen executable paths. Only the owning parent sets
`VERYSYNC_RECEIPT_TEST_STORE` and `VERYSYNC_RECEIPT_TEST_ID`. Keep
`VERYSYNC_S29_TRACE_DIR`, `VERYSYNC_S31_TRACE_REOPEN` and
`VERYSYNC_S29_PHASE_DIR` unset outside the trace driver. The first two enable
calibration independently of the phase directory used for observer barriers.
Keep `tests/common/process_window.rs` in the archive for packaged receipt tests.

### Test placement and execution

Assign each Rust target one layer and one `required-features` set in the
[inventory](../../.github/test-inventory.json). Use its named driver for
specialized cases and its consumer workflow for package checks. Reconcile
42 targets, 12 packaged targets and 23 registered ignores against the inventory.
Run [input_validation_contract](../../tests/input_validation_contract.rs) in
Quality with default and download features and on MSRV without defaults.
Cover constructor, combination, target and merged-state boundaries, receipt
decoding, redaction and rejection before dispatch.

| Layer | Evidence and route |
| --- | --- |
| `pure-logic` | Run deterministic contracts in Quality or the registered driver. |
| `cross-os-offline` | Run local fixtures without an engine on every cross-OS runner. |
| `fixed-artifact` | Verify pinned downloads against catalog digests in the engine workflow's artifact-catalog job. Preparation launches nothing. |
| `live-engine` | Use [engine tests](../../.github/workflows/engine-tests.yml) or the assigned isolated driver. Verify effects independently. |

Before trimming the `.crate`, migrate all dependent consumers, then derive
exclusions from the complete set of [Cargo.toml](../../Cargo.toml) `[[test]]`
targets requiring `engine-tests`.

Run `python3 -B -S .github/scripts/check-test-inventory.py` to reconcile module
reachability, packaging, ignores and active CI callers. Run
`python3 -B -S .github/scripts/check-test-hygiene.py` on the current tree,
including uncommitted files. Follow each `path:line [rule]` diagnostic, correct
the fixture or assertion and rerun guards. For a false positive, add a failing
control and a legitimate counterexample before narrowing the rule. Keep the
public history `--range` check independent. Never return success for a missing
fixture. Verify exact test names and pass counts for examples and diagnostics.

### Ignored cases and their owners

Register every `#[ignore]` in the inventory with its exact target, source,
conditions and caller. The parent test owns each `subprocess` helper and must
verify its result. The named `driver` owns privileged or specialized cases and
their cleanup. The `package_consumer` job runs selected cases against the frozen
archive. The two `manual_witness` cases below are the full allowance. Both are
in `transport_contract` under `download_receipt_controls`. Run each by full
name with `--ignored --exact --nocapture` and require one pass.

- The download contract maintainer owns `download_receipt_witness_ordinary_baseline`.
  Use a private temporary target and the loopback fixture. Review initial
  staging readiness, one body attempt and arrival, publication and the receipt.
  This baseline cannot establish Windows sharing-violation recovery.
- The Windows ARM64 fixture operator owns
  `download_receipt_windows_same_call_recovery_after_rollback`. Require a native
  Windows ARM64 host and a coordinated handle holder. Supply the private
  `VERYSYNC_DOWNLOAD_WITNESS_LOCK_ROOT`, `VERYSYNC_DOWNLOAD_WITNESS_HANDLE_LABEL`,
  `VERYSYNC_DOWNLOAD_WITNESS_COORD_NONCE` and `VERYSYNC_DOWNLOAD_WITNESS_COORD_PORT`.
  Verify holder identity, rollback before release, same-call recovery, one body
  arrival, final digest, intact sentinel and cleanup.

Recheck ownership, prerequisites and recorded evidence whenever the witness,
its caller or its ignore changes. Reject missing evidence and additional manual
exceptions. A normal suite that lists a witness as ignored provides no witness result.

### Required checks

- Use controlled local or loopback fixtures or fixed, digest-verified artifacts for
  blocking Tier 1 CI and release gates. Cover current Rust, MSRV and all-feature
  builds. Restrict Tier 2 live public probes such as wallpaper and
  upgrade feeds to explicit manual `workflow_dispatch` diagnostics. Never block a
  release on their availability.
- Set separate deadlines for readiness, each control request, transfer, graceful
  exit and cleanup. Never combine unrelated phases, blindly double timeouts,
  add speculative sleeps or relax checks on one platform to hide a failure.
- Reuse public or internal SDK primitives for protocol parsing, HTTP and cleanup
  in fixtures and helpers. Name targets and cases by observable behavior. Keep
  test policy and dependencies outside production code.
- Fail required gates on missing prerequisites, zero executed cases, conditional early returns, skips or
  unauthorized ignores. [Native shards](../../.github/native-shards.json) list
  subprocess helpers as well as specialized cases and control witnesses requiring
  explicit `--ignored` runs by dedicated drivers or in isolated environments.
  [The runner](../../.github/scripts/run-native-shard.py) merges platform entries
  into `allowed_ignored_helpers` and checks exact names and counts, rejecting
  undeclared, renamed or missing entries. Listing only accounts for ignores in ordinary shards.
  It proves neither execution nor success. Each required case must pass under
  its dedicated driver with every required assertion.

### Native fixtures and diagnostics

- Give multi-step failures `&'static str` labels. Report ambiguous internal routes
  or causes as `unknown`. Check `omit_log` before lazily calling private accessors
  such as `body_bytes()` and unit-test zero calls on omission. Classify logs only
  with static allowlisted terms matched at word boundaries on the same line.
  Compare private bytes without printing values. Use synthetic sentinel negative
  controls to test redaction on failure.
- Guard child processes and state roots with RAII. On both `Err` and panic,
  `Drop` must stop owned children and verify lease release before deleting state.
  Preserve the fixture if cleanup is uncertain. Handle exit races (`ESRCH` or
  `NotFound`) during process polling without masking other errors.
- Budget heavy QEMU requests from measured timings. Synchronize concurrent write
  and retry mocks on a server-side accept barrier instead of sleeping.
- For reconciled writes such as `ConfigurationSaveReport`, assert dispatch, HTTP
  response completeness and readback separately. A GUI reload can interrupt the
  response while readback confirms the effect. Record both outcomes. Fail a
  required write on missing dispatch or contradictory readback.

### Multi-node topology

For `startedAt` continuity, set `num_connections(1)` on both ends and assert both
readbacks. For one-way dialing with discovery disabled, register the non-dialing
`addresses=["dynamic"]` listener unpaused first, then register the dialer unpaused.

When both sides have concrete dial addresses and continuity is outside the test,
join folders and register peers with everyone `paused(true)`. Resume all nodes
only after every registration completes.

## Platform and effect evidence

Use local macOS for local development and self-checks. Use GitHub Actions hosted runners
on each target OS and CPU for cross-platform builds, reproduction, fix verification,
regressions and native acceptance, including both Mac architectures. Record source,
tree, job, actual OS build, architecture, engine digest and execution mode. Distinguish
native, compatibility, emulated and compile-only results. Investigate alternatives
for nonstandard targets and report gaps. Check MIPS standard library support, ARM ABI,
LoongArch requirements and Windows legacy dependencies individually.

Verify background UI separately from authenticated management. Test cancellation,
normal and abnormal exits including macOS forced exit, Linux parent threads and signals,
and Windows Job ownership. Check event order, cursor loss and recovery across disconnects
and restarts. Confirm file effects after conflicts, restore, reset and upgrades.
Preserve original errors and distinguish invocation mistakes from upstream defects.

Test local, SMB, SFTP, FTP and WebDAV success, denial, disconnect, credential change
and recovery only in prepared environments. Exercise synthetic large, small, numerous,
changing and offline files. Record workload, CPU, memory, queues, cache, throttling,
concurrency and outbound bytes without assuming a bandwidth saving or application layout.

Use separately authorized peers for actual network claims. Check two and three nodes,
share identity and permission, read-only forwarding, offline source and multiple senders
with digests and per-peer traffic. Verify discovery, NAT, direct paths, relay, loss and
recovery on the claimed networks. Loopback and hosted internet access prove no WAN route.
Keep official trackers disabled by default. A dedicated opt-in requires authorization
for registration metadata and bootstrap traffic, fresh empty identities, bounded
observation and cleanup. Registration alone proves neither traversal nor relay.

## Private credentials and manual live checks

Apply the [workspace exclusions](../../AGENTS.md#workspace--isolation) to
manual fixtures too. Library consumers must never access the real local
macOS Keychain. Exclude private tools and credentials from CI, logs, artifacts
and development worktrees. Check sync and backup exclusions independently of Git.

Limit manual checks to the authorized target, scope and time window. Before sending
requests, reject empty, duplicate, ambiguous, invalid or oversized inputs, including
invalid ports. Return redacted results and report only redacted field names and reasons.
Keep passwords, tokens, private keys and keyed state out of command arguments,
environment variables, logs and exceptions.

For official account checks, verify the isolated device starts signed out. Restrict
egress to the authorized official service and verify hostname and chain. Diagnose chain
failures without credentials. Use private input once, then independently read the same
device's login, license type, trial and expiry. Reconcile ambiguous outcomes before any
repeat. A response, signed-in state, valid entitlement and actual paid effect each need
their own proof. Refresh or claim trials only with explicit scope. Sign out, read back,
check persistence when required and verify cleanup. On interruption stop new work and
reconcile sessions, connections and processes. Leave unproved server revocation unknown.

For SSH checks, require an exact host and port match in a trusted, immutable
`known_hosts` file before authenticating through a private prompt on a fresh
connection without reuse, forwarding or fallback. Isolate test ports and never
put passwords on disk, in command arguments or in environment variables.
