# Testing and isolation

## Worktree and fixture ownership

Keep the main checkout clean. Use a dedicated Orca worktree and its private `<worktree>/target/`
outside ResilioSync for edits and checks. Record baseline, owner, task, exact paths,
artifacts and cleanup conditions. Preserve unique work and readable evidence before
removing only known, inactive paths. Retain anything with uncertain ownership.
Never create `.worktreeinclude`, share build directories or inject local secrets.

Before merging into or pushing to `main`, preserve in-flight work and verify GitHub.
Repeat the comparison at handoff. Record the primary checkout's branch, package
version and commit SHA. Compare them
with the current commit and package version on GitHub's `main` using read-only checks.
A cached `origin/main` cannot establish the live value. Report differences and anything
you could not verify separately.

For a read-only review, leave the original workspace unchanged and report the exact
commit SHA reviewed. Do not sync, switch branches or push.

Never contact, stop or change an active host installation. Use an architecture-matched
private binary, new persistent state, identity, keys, endpoints and synthetic data
for each test instance. Verify ownership before any process operation. Never kill by name.

## Engine tests

The `prepare_engine` example lives in `tests/fixtures/prepare_engine.rs`.
Set `VERYSYNC_TEST_SCRIPTS_DIR` to the absolute checkout path of `.github/scripts/`
when testing an unpacked crate. H8 keeps standard-library discovery independent
of installed packages. Run `python3 -B -S -m unittest discover -s .github/scripts -p 'test_*.py'`.
Run discovery separately under `.github/scripts/venv_tests/` with its fixture
dependencies installed in a dedicated virtual environment.

1. Follow the [fixture instructions](../../CONTRIBUTING.md). Select the exact v2.33.2
   catalog package. Run `cargo +1.89.0 run --example prepare_engine --features engine-tests,download --locked -- --package "$PACKAGE" --parent "$PRIVATE_PARENT"`
   with a private parent. The helper verifies the pinned HTTPS archive size and SHA-256
   and extracts only the executable. A verified local archive may be supplied with
   `--archive`. Preparation alone launches nothing.
2. Explicitly set `VERYSYNC_TEST_BINARY` and `VERYSYNC_TEST_BINARY_SHA256` from the
   same preparation receipt. Verify path, digest and architecture before launch.
   Choose a new private absolute evidence directory and fetch locked dependencies.
3. Run `python3 -B .github/scripts/run-isolated-engine-tests.py --toolchain 1.89.0 --test-target engine_control --evidence-dir "$EVIDENCE_DIR"`.
   Select the actual target and mechanism for other cases. Keep the wrapper's
   non-forwarding HTTP 403 loopback proxy. Preserve the separate unit test in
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

### Test placement and execution

Keep each test target within one of three layers and one `required-features` set.
Route `pure-logic` to [Quality](../../.github/workflows/quality.yml)
unless the inventory specifies a dedicated `driver`. Route `cross-os-offline` to
[cross-OS contracts](../../.github/workflows/cross-os-contracts.yml) and
`live-engine` to [engine tests](../../.github/workflows/engine-tests.yml) and
dedicated drivers, with an optional `consumer` workflow for `live-engine` targets.
Before trimming the `.crate`, migrate all dependent consumers,
then derive exclusions from the complete set of [Cargo.toml](../../Cargo.toml)
`[[test]]` targets requiring `engine-tests`.

Keep `.github/test-inventory.json` accurate and pass `.github/scripts/check-test-inventory.py`.
Run `.github/scripts/check-test-hygiene.py` on the current tree only, never in
`--range` history checks. Register the actual caller of every `#[ignore]` in the
inventory. Cap manual witnesses and review each exception. Never use an unregistered
environment check to return success early and bypass ignore or nonzero execution
checks. Run embedded tests in `examples/` and `.github/diagnostics/` in CI and
verify exact test names and pass counts.

- Use controlled local or loopback fixtures or fixed, digest-verified artifacts for
  blocking CI and release gates. Restrict live public probes such as wallpaper and
  upgrade feeds to explicit manual `workflow_dispatch` diagnostics. Never block a
  release on their availability.
- Set separate deadlines for readiness, each control request, transfer, graceful
  exit and cleanup. Never combine unrelated phases, blindly double timeouts,
  add speculative sleeps or relax checks on one platform to hide a failure.
- Reuse public or internal SDK primitives for protocol parsing, HTTP and cleanup
  in fixtures and helpers. Name targets and cases by observable behavior. Keep
  test policy and dependencies outside production code.
- Fail required gates on missing prerequisites, zero executed cases, skips or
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

## Private launcher

Agents, builds, ordinary tests and library consumers must never access real local
Keychain credentials or read, copy or commit `.env*` files, including `tools/.env`.
Never retain plaintext `.env*` files on disk. Keep private tools and credentials out of
the public repository, development worktrees, Orca Project Secrets, ordinary agent
terminals, CI, logs and artifacts. Check sync and backup exclusions separately from Git ignores.

Store development credentials by service in the local macOS `login.keychain-db`.
Encode each record as one line of compact ASCII JSON, pass its hex encoding to
`/usr/bin/security -i` via stdin and verify each write by reading it back.
Only a separately authorized, untracked private launcher outside the development
worktree may read the required service record on demand. Never fall back to `.env`.
Limit operations to the approved target, scope and time window. Return redacted results.

Reject empty, duplicate, ambiguous, invalid or oversized inputs, including invalid
ports, before sending requests. Report only redacted field names and reasons. Keep
passwords, tokens, private keys and keyed state out of `argv`, environment variables,
logs and exceptions. Offline unit tests must use only synthetic data and block access
to the real Keychain, SSH and protected paths.

For official account checks, verify the isolated device starts signed out. Restrict
egress to the authorized official service and verify hostname and chain. Diagnose chain
failures without credentials. Use private input once, then independently read the same
device's login, license type, trial and expiry. Reconcile ambiguous outcomes before any
repeat. A response, signed-in state, valid entitlement and actual paid effect each need
their own proof. Refresh or claim trials only with explicit scope. Sign out, read back,
check persistence when required and verify cleanup. On interruption stop new work and
reconcile sessions, connections and processes. Leave unproved server revocation unknown.

For named SSH checks, strictly verify the host and port against an immutable, trusted
`known_hosts` file. Stop on missing or changed trust before authentication. Use only a
private prompt on a fresh connection without reuse, forwarding or fallback. Never put
passwords on disk, in command arguments or in the environment.
For connectivity alone verify
the expected OS and successful exit, then disconnect. Keep network test ports separate.
