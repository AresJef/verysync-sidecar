# Architecture invariants

Use the [eleven shared foundations](engineering-craft.md#shared-internal-foundations-index)
for cross-domain mechanics. Borrow domain clients from one `Client` to share
credentials, serialization and budgets.

## Ownership and recovery

### Generation isolation

Keep the ready generation separate from an incomplete start. Under both locks
verify the attempt, generation, tree exit, device and selected program before
recovery. Reconcile stopped CLI changes in that same generation. Refuse takeover
or cleanup of unowned nonempty state, unknown external configuration or uncertain
ownership. Reap only the owned Unix process group or Windows Job. Confirm tree
exit and state release before reuse. Borrowed connections may request shutdown,
but the reply proves acceptance only.

After GUI credential changes reauthenticate, share the lock and budget with
the replacement connection and let the managed owner adopt it without reentry.
In [process.rs](../../src/managed/process.rs) clear inherited `VSMONITORED` and
set `VSMONITORED=yes` on Linux and non-helper Windows launches. Requalify direct
and helper behavior before changing `BASELINE_ENGINE_VERSION == "v2.33.2"`.

### Upload-receipt binding

Bind one managed upload to its owner, generation, location and target digest.
Make the receipt available before observing installation. Bind receipts,
write-ahead log checkpoints and independent cursors to their original targets.
Revalidate source and prefix before resume. If publication is uncertain,
reconcile read-only before any new action and protect existing files.

### Single-handle verified extraction

Bound the local archive copy, check length and pinned SHA-256 and extract only
the selected regular file from that same private handle. Bound entry counts and
expanded bytes, verify executable headers for the target and retain only the
verified copy.

## Library scope

- Expose one framework-independent API for servers, desktop clients and tools.
  The host chooses roles, timing and order. Keep application policy out of
  defaults and acceptance criteria. Keep blocking work off Tokio threads.
- Control the official engine without reimplementing sync or its UI. Map every programmable free or licensed behavior in the
  [capability inventory](../capabilities.csv). Include behaviors discovered through the GUI.

Distinguish configuration, resource reads and explicit system actions for language, QR codes, wallpaper, static
assets, metrics and opening folders. Count verified operations separately from routes, aliases and resources.

## Input, error and resource contracts

Apply the [public boundary vetoes](engineering-craft.md#public-input--output-veto-lines)
across minimal, default and all features.

- Construct validated values, then check combinations and recheck constraints
  that depend on a target or merged state. Keep legacy reads distinct from
  writable types. The 17 patch types select fields explicitly. Omission leaves
  a field unchanged. Use `decode` for persisted `DeliveryReceipt`, `UpgradeReceipt`,
  `ControlOperationReceipt` and `LocalSyncRunReceipt`. Require explicit effect
  classification for raw calls under the same connection trust and limits.
- Use [Error](../public/error-handling.md) as the shared classification.
  `admin::GuiLoginError` and `managed::ManagedStartError` retain extra evidence
  before conversion. `ErrorLocation` names the public entry and affected input.
  Keep SDK dependency causes behind `OpaqueError` with only pure OS
  `std::io::Error` leaves exposed. `ManagedLogError` and `FolderSyncError` carry
  diagnostics. `CallbackError` preserves caller errors through `source()`.
  Isolate unwinds during callback creation, polling and drop. Aborts cannot be
  caught. Preserve prior submission evidence through callback failures.
- Bound response diagnostics to 4 KiB each and 64 KiB per batch, process
  diagnostics to 64 KiB. Expose raw data only by named accessors. Render via
  `SafeTextPreview` with masking before truncation and explicit missing or
  truncated states.
- Admit at most 16 concurrent short blocking tasks process-wide on OS threads.
  Before dispatch, release permits and guards on lock contention and back off
  within the original deadline. Bound retry tables, native handles and process
  reaping slots and reclaim idle resources.
- Disable implicit transport retries, redirects, ambient proxies and transparent
  decompression. Enforce header limits at each hop (128 fields and 64 KiB,
  possibly less in the transport). Cap buffered bodies at 32 MiB, default
  1 MiB. Check raw components, codec depth, byte counts and arithmetic before
  allocation and during reads. Queueing, retries and verification share a deadline.
- Apply backpressure to single subscriptions. Bound the shared ring by count
  and bytes. Pause only a lagging reader on `Gap(SubscriberLagged)` until
  explicit resync restores the current view. Lost history stays lost.
  Bound cache and staging inventories, offer optional quotas and leave automatic
  cleanup disabled by default. Protect active entries.

## API and outcomes

- Offer typed methods and reusable raw requests on the same management connection. Merge aliases only with identical
  parameters, permissions, data effects and completion criteria. Demonstrate combinations in examples first. Extract helpers
  only for repeated stable needs. Follow native relationships when generating, checking or joining shares. Report success,
  pending admission or failure. Expose native automatic acceptance and schedules as caller choices. Avoid onboarding policy.
- Separate implementation, tested environments and live eligibility in guides and capability queries. Record version,
  platform, configuration, interface prerequisites, license and upstream defects. Distinguish unknown, unsupported,
  unlicensed, unverified and defective behavior even on HTTP success or empty output.
- Validate external responses. Retain unknown fields and events where possible and represent unknown enum
  values explicitly. Coordinate same-resource writes within a client. Use upstream revisions or
  conflict handling between managers without promising cross-process locks or transactions. Separate saved, restart pending,
  effective and partially failed changes.
- Return matchable errors through `Result` for connection, HTTP, application body, authentication, authorization,
  compatibility, conflict, timeout and uncertain outcome. Keep useful upstream causes with secrets redacted. Ordinary failures
  must never panic or terminate the host.
- Provide handles for observable long tasks with progress and completion waits. Cancelling a wait leaves submitted work
  outstanding. Issue a separate stop only where supported. Retry only allowlisted idempotent reads within the device budget,
  never HTTP 4xx/5xx or TLS rejection. Preserve `MutationOutcomeUnknown` and
  the original result after uncertain dispatch. Reconcile before any new write.
  Offer bounded, disableable event reconnect with cursors where
  available. Report gaps explicitly. Never replay writes, change credentials or restart on reconnect. Report unexpected
  process exits and expose explicit restart. Keep supervision recipes in examples first.
- Stream large files. Page or cap lists as supported. Bound queues, logs, reconnects and caches with documented or
  configurable limits. Measure defaults. Missing metrics remain unknown.

## Platforms and program supply

- Check macOS, Windows and Linux against each specific official build, including legacy variants. Follow
  [verysync-v2332-limitations.md](verysync-v2332-limitations.md). Investigate dependency alternatives before proposing a
  narrower target. Document gaps. Pin `v2.33.2` independently of the latest release. Expand support only after regression.
  Reject unverified versions by default, allow explicit trials and always reject known incompatibilities. Upgrade only on
  request. Verify binary, backup, result and recovery. Test both configuration and database compatibility before promising
  rollback.
- Use native `Path` and `PathBuf` operations without string concatenation. Convert only at string boundaries and reject loss.
  Require the target's `PathStyle` for remote paths. Exercise Chinese names, Unicode, spaces, long paths, case and links.
- Accept an explicit executable or opt-in download and cache. Pin version, OS, architecture, variant, official URL and
  SHA-256. Require the same digest on mirrors. Contain temporary downloads and extraction, including traversal and links.
  Verify before activation and preserve valid or in-use entries across concurrent work, cancellation, interruption and
  corruption. Reuse valid cache offline. Fetch only the selected version online and fail clearly if unavailable.
- Our Rust code uses `MIT OR Apache-2.0`. Dependencies and the engine retain their own terms. Verify redistribution rights
  before bundling binaries in GitHub, crates, installers or images. Document integration. Applications own packaging, signing
  and notarization.

## Processes and management

- Dependency resolution and compilation never fetch or start VerySync. Use explicit runtime APIs and structured arguments
  without shell assembly. Leave logging, signals, exit, services, startup and firewall to the caller. Assume no helper daemon.
  Separate command connections from owned process management.
- Default each managed engine to private persistent state and one live owner per directory. Reuse identity on restart.
  Verified program caches may be shared. Default to stopping with the host unless explicitly kept running. Authenticate and
  verify version and identity before attaching. Attachment and disconnect leave the existing process, UI and settings alone.
  Require explicit changes, shutdown or restart.
- Start and restart require a live, correctly identified engine accepting authenticated commands. Peer reachability and sync
  need separate evidence. Stop requires confirmed process exit. Verify pause and resume against their actual scope. Separate
  failure, timeout and unconfirmed submission. A remote disconnect proves no exit.
- Retain identifiable cleanup or management handles and diagnostics across cancelled startup, timeout or failed readiness.
  Check connection drop, runtime shutdown, normal exit and forced termination separately per platform. Neither object drop nor
  lock release proves death. Verify actual occupancy and identity before reusing state.
- Keep managed instances in the background through restart, recovery and upgrade. Verify management availability separately.
  Check windows and browser launches on both desktop systems, menu bar and Dock on macOS, tray and extra consoles on Windows,
  and headless operation on Linux. Document effects and require explicit calls to open UI.
- Prefer private Unix sockets on macOS and Linux and loopback TCP on Windows. Test explicit addresses and fallbacks per
  platform. Protect state, keys, certificates and local channels with OS permissions. Redact logs, errors and diagnostics.
  Generate and persist a separate management API key per new instance unless provided. Reuse it across restarts and rotate
  only explicitly. Existing instances use caller credentials.
- Separate GUI REST, Tunnel, metrics and debug listeners from one another and from P2P. Support caller-specified remote HTTP
  or HTTPS independently of official Pro tunnels. Validate HTTPS certificates with explicit trust and proxy options. Give
  connect, ordinary requests, long waits and stop separate deadlines and report submission on cancellation.

## Data and acceptance

- Model management credentials separately from read-only and read-write shares. Keep send and receive settings independent of
  permissions. Test onward serving from read-only nodes. Separate unlinking from disk deletion. Scope delete, overwrite,
  rollback and restore to explicit targets and document consequences. Leave confirmation UI and business authorization to
  callers. Report verified receipt, scan, index and file state. Idle folders or a received file cannot prove a multi-file
  transaction or an atomic snapshot of changing data.
- Accept each module against interface sources, typed calls, prerequisites, responses, readback, effects, failures and
  recovery. Test free use, license denial and authorized effects separately under
  [testing-and-isolation.md](testing-and-isolation.md). Missing resources stay unverified. Require agreed features, platforms,
  docs and examples to meet their gates. Document every breaking change in the
  [0.3.0 migration guide](../public/migration-0.2-to-0.3.md).
  Maintain SemVer compatibility throughout `0.3.x`. Follow [release-and-packaging.md](release-and-packaging.md) for
  formatting, lint, builds, examples, documentation, licensing and package integrity. Keep current behavior and important
  changes documented. Publish only verified, sanitized research and synthetic examples.

## User-Visible Language

Write natural English for developers, end users and maintainers across library output,
errors and causes, warnings, prompts, confirmations, success, progress, cancellation,
empty and partial results, README, API docs, examples, help, workflows, registry and releases.
Lead with the event and object. State known and unresolved effects on files, settings
and identity. Give one safe next action if needed. Keep routine success short. Explain
terms on first use and put identifiers, status codes and diagnostics after the explanation.

Protect privacy by default. Preserve API contracts, error types and chains, exit codes,
protocol values and machine output. Keep legal text, official wording and raw receipts
intact and explain their significance separately. Identify existing consumers of mixed
output and test both human and machine views.

For each changed entry point record source, audience, trigger, before and after wording
or reason to retain it, and rendered or runtime evidence. Check clarity, accuracy and
compatibility at the actual surface.
