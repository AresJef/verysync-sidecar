# Engineering craft

Use this guide to review a change against observable behavior. Cite the affected
caller, boundary or test when rejecting a change. Line count alone proves little.

## Nine Constitutional Principles (Audit Rubric)

| Principle | Pass signal | Reject trigger |
| --- | --- | --- |
| Keep code clear | The normal path reads in order and failure states remain visible. | Dense branches hide outcomes or a wrapper only forwards to one implementation. |
| Share implementation | Two or more sites enforcing one contract call the same implementation. | Callers copy validation or security decisions. |
| Remove redundancy | One source owns each decision and obsolete branches leave with the change. | A second table, default or dead path can drift. |
| Trust validated types | Boundaries validate input once and internal code uses the resulting type. | Layers recheck an invariant without new input or suppress a failure. |
| Prefer proven tools | Rust standard APIs or existing crates implement the required semantics. | Custom parsing or a new dependency duplicates available behavior. |
| Preserve security | Each applicable L1 safeguard has independent evidence. | Simpler code weakens even one protection or overstates verification. |
| Keep maintenance local | Names describe behavior, errors retain causes and each exact pin cites a reproducible compile-time ABI assertion. | A generic error erases the failing operation or an exact pin lacks a reproducible compile-time ABI assertion. |
| Retire legacy code | Caller and platform checks establish a migration path. | An ownerless shim, obsolete milestone or unexplained identifier survives. |
| Fix root causes | A controlled comparison demonstrates the fix at the responsible boundary. | A platform exemption, extra wait or later success hides the original defect. |

## True Security Floor vs Over-Defensive Bloat

These nine L1 protections apply independently. Removing redundant work must preserve
each applicable protection. The right column identifies work to remove.

| Boundary | Preserve | Remove |
| --- | --- | --- |
| Credentials | Redact secrets in errors, logs and diagnostics. Never access `.env` files or real local Keychain development credentials. | Wrappers that discard the entire error chain to hide a secret. |
| Files and archives | Prevent symlink and reparse point traversal, verify opened handles and bound extraction. | Repeated path checks that race the open. |
| Path semantics | Use native local `Path` and `PathBuf` and explicit remote `PathStyle`. Reject loss. | String round trips and repeated validation of unchanged typed paths. |
| Private state | Restrict state directories and keys with OS permissions and Windows DACLs. | Speculative cross-process locks without an ownership contract. |
| Resources | Bound response reads, queues and logs before memory can be exhausted. | Buffering an entire body to check its size twice. |
| Writes | Never blindly retry. Preserve `MutationOutcomeUnknown` and reconcile before repeating. | Swallowed errors, false success, doubled timeout budgets and arbitrary sleeps. |
| Native code | Keep `unsafe_code = "deny"` except in minimal reviewed native modules. Justify each block with `// SAFETY:`. | Broad exemptions and layers that only forward unsafe calls. |
| Isolation | Work in a separate Orca worktree with private build output and dedicated fixtures. Never contact active VerySync. | Compatibility shims that fall back to host state. |
| Evidence | Distinguish build, transmission, API response and independently verified engine effect. | Counting missing prerequisites, zero cases, skips or unauthorized ignores as passes. |

For filesystem operations, protect every traversed component. Use `O_NOFOLLOW`
or `FILE_FLAG_OPEN_REPARSE_POINT` where applicable and check the resulting handle
for type and identity before use. A flag on the last component alone cannot protect
the parent chain. Constrain archive destinations, entry counts and expanded bytes.

Revalidate when a new trust boundary appears. A validated path can name a different
object after a concurrent replacement. A typed value passed unchanged between pure
functions needs no second parser. Keep the check that detects the real change.

## Shared Primitives, Anti-Hand-Rolling & Zero-New-Runtime-Deps Gate

1. **Use what ships.** Check Rust `std` and existing production dependencies first.
   Consider `url` and `percent-encoding` for URL components, `serde` and `serde_json`
   for wire data, `tokio` and `tokio-util` for asynchronous work, `sha2` for hashing
   and `reqwest` for HTTP. Verify behavior on the intended targets and features.
   Check failure handling and resource limits before replacing custom logic.

2. **Share the smallest contract.** When two or more sites enforce the same rule
   or security decision, move it into one narrow internal primitive. Keep caller
   policy at each call site. Add no production crate for this extraction.
   Leave clear single-use logic local. Avoid switch-driven helpers for unrelated
   contracts. For example, a read and a write may share response parsing while
   requiring different retry decisions. Exercise both callers after extraction.

3. **Keep new production dependencies at zero.** Compare the full resolved production
   graph across platforms, optional features and features disabled by default.
   Include transitive additions. Never promote a development dependency as a shortcut.
   A crate already present in a test build may still be new to consumers.

   Propose an exception only if no safe equivalent exists. Document the missing
   guarantee, alternatives tried and affected targets. Supply written evidence for
   MSRV 1.89, license compatibility with `MIT OR Apache-2.0`, current RustSec
   findings and measured size impact. Keep the default until the exception is approved.

## Dependency Pinning, Cut-Legacy & No-Patch Rules

### Exact versions

Use standard SemVer ranges with `Cargo.lock` and `--locked` for reproducible checks.
Require a reproducible compile-time ABI assertion for every exact `=` dependency pin.
Behavioral evidence may supplement the assertion but cannot replace it.
Place a comment next to the pin identifying the assertion and what permits removal.

For example, [Cargo.toml](../../Cargo.toml) pins `libc = "=0.2.186"`. On GNU/Linux
MIPS64, [src/lib.rs](../../src/lib.rs) checks socket constants at compile time.

```rust
const _: () = assert!(libc::SOCK_STREAM == 2 && libc::SOCK_DGRAM == 1);
```

Test replacement bindings against the affected target before relaxing the pin.
A successful build on another architecture cannot establish that ABI.

### Retirement

Trace callers, feature combinations, supported platforms and migration destinations.
Document replacements and observable changes before deleting obsolete paths.
Remove stale phase narratives, unsourced IDs and shims without a current owner.
Retain active ABI guards and original failure records. Preserve a reproducible
case even when the obsolete implementation that exposed it disappears.

### Root cause

Capture the first failure with its inputs, platform, versions and deadline.
Identify which layer owns the violated guarantee. Fix that layer and run positive
and negative controls before and after under matching conditions. Show that the
valid case works and the invalid case still fails for the expected reason.

Keep native refusals visible. Document engine defects and their verified scope.
Never weaken checks on one platform, stack timeouts or add sleeps to make a test
pass. Record later successes separately so the first failure remains attributable.

## Risk-Tiered Review (L1 vs L2)

**L1** covers production behavior, public APIs, security, state, redaction, isolation,
package allowlists and Orca safety. Review any change affecting these boundaries
as L1, including a test or workflow change that alters what a release gate accepts.

**L2** covers fixtures, CI, diagnostics and hygiene scripts confined to support work.
Apply all nine principles. Delete unnecessary machinery freely within that scope.
Reuse SDK capabilities and keep test policy, dependencies and state out of production.

Record the following evidence for each review decision.

1. Identify the triggering behavior or duplicated decision.
2. Name the responsible boundary, risk tier and affected consumers or platforms.
3. Explain what to keep or remove and which guarantee survives.
4. Give comparable positive and negative results, unverified cases and a rollback path.

## Shared Internal Foundations Index

Check these five foundations before adding a helper.

| Responsibility | Implementation |
| --- | --- |
| Digest encoding and parsing | `src/internal/hex_digest.rs` |
| File locks, private files and atomic publication | `src/internal/fs_safe.rs` |
| HTTP clients, download sources and transport errors | `src/internal/http.rs` |
| Retry policy and write outcomes | `src/internal/retry.rs` and `src/internal/workflow.rs` |
| Timestamp conversion | `src/internal/timestamps.rs` |

Keep strict `appconf.yaml` subset parsing in `src/managed/appconf.rs`.

## Shared Test Primitives

Reuse these cross-module contracts. Keep single-purpose fixtures with their callers
and leave fault policy to the test. Rust paths below are relative to `tests/common/`.

| Responsibility | Implementation and scope |
| --- | --- |
| Loopback sockets | Use [test_net](../../src/internal/mod.rs) for library tests and [net.rs](../../tests/common/net.rs) for integration fixtures. Both exclude ports 18886 and 21027. The latter also provides UDP allocation and controlled shutdown. |
| HTTP | [http_wire.rs](../../tests/common/http_wire.rs) frames requests, [mock_server.rs](../../tests/common/mock_server.rs) scripts replies and bounds capture, [concurrent_http.rs](../../tests/common/concurrent_http.rs) owns concurrent servers and [http_proxy.rs](../../tests/common/http_proxy.rs) forwards requests. |
| Fixture inputs and state | [env.rs](../../tests/common/env.rs) decodes fixture inputs, [test_scripts.rs](../../tests/common/test_scripts.rs) selects interpreters and script directories, [private_fixture_directory.rs](../../tests/common/private_fixture_directory.rs) protects directories and [setting_dat.rs](../../tests/common/setting_dat.rs) bounds native state reads. |
| Engine ownership | [managed_fixture.rs](../../tests/common/managed_fixture.rs) selects fixed program options, [engine_fixture.rs](../../tests/common/engine_fixture.rs) supplies isolated engines and [lifecycle.rs](../../tests/common/lifecycle.rs) handles restart, shutdown and exit confirmation. |
| Peers and checks | [private_peer_process.rs](../../tests/common/private_peer_process.rs) owns Python peers, [private_redial.rs](../../tests/common/private_redial.rs) schedules fixture reconnects and [wait.rs](../../tests/common/wait.rs) bounds polling. Use [private_match.rs](../../tests/common/private_match.rs) for value-free checks and [preferences.rs](../../tests/common/preferences.rs) for preference mutation and readback assertions. |
| Redacted failures | [step_err.rs](../../tests/common/step_err.rs) adds step context, [license_diagnostic.rs](../../tests/common/license_diagnostic.rs) filters license diagnostics, [peer_events.rs](../../tests/common/peer_events.rs) summarizes events and [sync_diagnostics.rs](../../tests/common/sync_diagnostics.rs) reports peer and core observations on failure. |
| Independent consumers | [consumer_harness.py](../../.github/scripts/consumer_harness.py) builds consumers against a frozen package across repository drivers. |
