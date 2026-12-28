# Engineering craft

Use this guide to review a change against observable behavior. Cite the affected
caller, boundary or test when rejecting a change. Line count alone proves little.

## Review principles

Apply all twelve principles independently. A simpler implementation must preserve
each applicable L1 safeguard and the evidence that establishes it.

| # & Principle | Pass signal | Reject trigger |
| --- | --- | --- |
| 1. Host control | One framework-independent async crate uses caller Tokio and feature flags. Connecting, downloading, starting, stopping and upgrading require explicit runtime requests. | Builds touch the engine, the SDK implements sync, UI or CLI, or it takes over business authentication, encryption, models, deployment or host globals. |
| 2. Evidence | Pin the verified official engine. Separate implementation, tested conditions and current entitlement. Record build, dispatch, reply and independently verified effects separately. | Silent version trials, invented enum meanings, HTTP 200, readback or idle state standing in for success, or a weaker check or longer wait masking a defect. |
| 3. Typed intent | Validate values, combinations and target state. Preserve legacy reads, narrow options by use case and distinguish omission, clearing, unregistering and disk deletion. Raw calls declare effects and share trust and limits. | Implicit conversion, width-dependent wire values, broad options, lossy or normalized local paths, or inferred remote path style. |
| 4. Ownership | Separate borrowed control from managed lifecycle. Require authenticated readiness, locked private state, matching device, program and generation, then confirmed tree exit and state release before reuse. | Treating a shutdown reply as exit, killing by name or taking over unknown configuration, ambiguous instances or unowned nonempty state. |
| 5. Handles and trust | Protect the full path chain, check open handles, permissions and Windows DACLs, then publish atomically from private staging. Verify target, length, pinned SHA-256 and executable headers. Require strict TLS by default and explicit trust and proxy choices. | Reopening a verified archive by name, overwriting protected files, trusting a pathname across replacement, insecure downgrade or ambient proxy. |
| 6. Single submission | Serialize client writes, check target and conflicts, preserve original evidence and reconcile uncertainty read-only. Retry only allowlisted idempotent reads within the device budget and original deadline. | Transport retries or redirects, retrying HTTP 4xx/5xx or TLS refusals, replay after cancellation, timeout or failed readback, cross-writer transaction claims or unverified resume. |
| 7. Bounded resources | Check known limits before allocation, meter reads with checked arithmetic and stream large files. Bound resident counts, bytes, depth, workers, handles and queues. Share deadlines through verification. | Transparent decompression, duplicate large buffers, blocking Tokio, uncapped retry or reaper state, or automatic cleanup by default or of in-use data. |
| 8. Structured outcomes | Classify failures by cause across domains. Preserve public location, stage, source, original outcome and separate evidence failures. Return typed next actions and isolate callback unwinds. | Panics on ordinary errors, exposed dependency types, parsing prose for decisions or losing a dispatched write when a callback fails. |
| 9. Private diagnostics | Redact credentials, opaque IDs, paths, messages, receipts and payloads by default. Mask the complete source before clipping. Require explicit plaintext access. | Secret-bearing formatting, lost cause chains, missed JSON escapes or URL userinfo, unescaped controls or bidi controls, or silent truncation. |
| 10. One owner per decision | Keep the normal path linear. Share repeated contracts, trust unchanged validated values and keep domain policy local. Prefer std and existing crates. | Dead paths, pass-through wrappers, duplicate policy, unjustified pins or widening unsafe scope beyond reviewed native blocks with individual `// SAFETY:` justifications. |
| 11. High-signal tests | Pair positive and negative behavioral controls at the lightest sufficient layer. Isolate fixtures, preserve first failures and verify cleanup. Guard inventory, hygiene, public rustdoc contracts, offline snippets and report use. | Fragile implementation checks, sleep-based readiness, live public dependencies in blocking CI, missing prerequisites, early success, zero cases or unregistered skips. |
| 12. Public delivery | Scan allowlisted English sources and every outgoing commit. Ship only licensed consumer inputs under all three size and count limits. Check links, external baselines, consumers, commit, package digest and acceptance evidence. | Private files, credentials, host paths, symlink inputs, engine binaries, internal CI, oversized inventories, incompatible patches, unmapped breaks or replayed release writes. |

## Public Input & Output Veto Lines

Reject a public change that violates any of these contracts.

- Require validated types at business entries. Reject raw primitives and
  implicit conversions. Keep input fields private and read-only outputs public.
  Separate permissive read models from strict high-risk write types.
  Construct single values first, then validate combinations, including target
  and merged state when known. Decode persisted credentials and receipts explicitly.
- Require infallible `*Patch` setters returning `Self`, `is_empty(&self) -> bool`,
  `selected_field_count(&self) -> usize` and `validate*` methods. Update the
  applicable `PRIVATE`, `IDS`, `RECEIPTS` and `PATCHES` sets in
  [check-public-inputs.py](../../.github/scripts/check-public-inputs.py) and extend
  the [boundary matrix](../../tests/input_validation_contract.rs) with each change.
- Use `Error` or the existing `admin::GuiLoginError` and `managed::ManagedStartError`
  at their specific boundaries. `OpaqueError`, `CallbackError`, `ManagedLogError`
  and `FolderSyncError` carry causal evidence only. Reject parallel business
  errors or leaked dependency errors. Use only public Rust names for
  `ErrorLocation` entries, parameters and fields. Reject internal helpers,
  private fields and JSON wire keys.
- Exclude dynamic bodies from default `Debug`, `Display` and logs. Use exactly
  `[REDACTED]` for masked values, no plaintext `Display` on sensitive IDs and
  only `SafeTextPreview` for display of sensitive text.
- Forbid bare `unwrap()` in production. Reserve `expect()` for locally provable
  internal invariants. Mark new public error classifications `#[non_exhaustive]`
  and register them in [check-error-contracts.py](../../.github/scripts/check-error-contracts.py).
  Require a nonempty `# Errors` section for every fallible public API and
  `#[must_use]` on structured workflow reports.

Revalidate only at a new trust boundary. A pathname can change between
validation and open. Protect every component against links and reparse points
with `O_NOFOLLOW` or `FILE_FLAG_OPEN_REPARSE_POINT` where applicable. Check
the open handle's type and identity. A final-component flag leaves parents exposed.

## Shared contracts and dependency approval

When two sites enforce the same decision, extract one narrow primitive and
exercise both callers. Keep single-use logic local. Reads and writes may share
parsing while requiring separate retry policies. Add no crate for extraction.
Check std and existing crates on the affected targets and features, including
failure behavior and resource limits.

Default to zero new production dependencies. Compare the resolved graph across
platforms and optional features, including transitive additions and promoted
dev dependencies. Seek approval only if no safe equivalent exists. Document
the missing guarantee, alternatives, targets, MSRV 1.89, compatibility with
`MIT OR Apache-2.0`, current RustSec findings and measured size impact.
Keep the default pending approval.

### Exact versions

Use standard SemVer ranges with `Cargo.lock` and `--locked` for reproducible checks.
Require a reproducible compile-time ABI assertion for every exact `=` dependency pin.
Behavioral evidence may supplement the assertion but cannot replace it.
Place a comment next to the pin identifying the assertion and what permits removal.

For example, [Cargo.toml](../../Cargo.toml) (lines 81-82) pins `libc = "=0.2.186"`. On GNU/Linux
MIPS64, [src/lib.rs](../../src/lib.rs) (lines 45-49) checks socket constants at compile time.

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
as L1, including any test, script or workflow change that alters what a release gate accepts.

**L2** covers fixtures, CI, diagnostics and hygiene scripts confined to support work.
Apply all twelve principles. Delete unnecessary machinery freely within that scope.
Reuse SDK capabilities and keep test policy, dependencies and state out of production.

Record the following evidence for each review decision.

1. Identify the triggering behavior or duplicated decision.
2. Name the responsible boundary, risk tier and affected consumers or platforms.
3. Explain what to keep or remove and which guarantee survives.
4. Give comparable positive and negative results, unverified cases and a rollback path.

## Shared Internal Foundations Index

Use the [production module list](../../src/internal/mod.rs) before adding helpers.

| Module in `src/internal/` | Shared contract |
| --- | --- |
| `callback` | Guard callback construction, polling and drop against unwinds. |
| `fs_safe` | Lock files, protect private state and publish atomically. |
| `hex_digest` | Encode and parse hexadecimal digests. |
| `http` | Configure clients, download sources and transport errors. |
| `limits` | Define resource ceilings and defaults. |
| `redact` | Mask sensitive text and prepare safe previews. |
| `retry` | Classify retryable reads and account for budgets. |
| `timestamps` | Convert timestamps. |
| `validate` | Check bounds, paths and authorities. |
| `worker_pool` | Admit short blocking tasks and back off on lock contention. |
| `workflow` | Dispatch writes and preserve submission and verification outcomes. |

Keep strict `appconf.yaml` subset parsing in `src/managed/appconf.rs`.

## Shared Test Primitives

Keep fault policy and one-off fixtures local. Start with these contracts under
`tests/common/` unless a different location is given.

| Responsibility | Reuse |
| --- | --- |
| Loopback | Library `test_net` in `src/internal/mod.rs` and integration `net.rs` exclude ports 18886 and 21027. Use the latter for UDP and shutdown. |
| HTTP | `http_wire.rs` frames requests, `mock_server.rs` bounds capture and scripts replies, `concurrent_http.rs` and `http_proxy.rs` handle concurrency and forwarding. |
| State and ownership | `private_fixture_directory.rs`, `setting_dat.rs`, `managed_fixture.rs`, `engine_fixture.rs` and `lifecycle.rs` protect state, select programs and confirm exit. |
| Peers and evidence | `private_peer_process.rs`, `wait.rs`, `private_match.rs`, `step_err.rs` and `sync_diagnostics.rs` own peers, bound waits and report value-free comparisons and failures. |
| Independent consumers | [consumer_harness.py](../../.github/scripts/consumer_harness.py) builds against a frozen package. |
