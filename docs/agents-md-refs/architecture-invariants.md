# Architecture invariants

Use [engineering-craft.md](engineering-craft.md) for design decisions and review criteria.

## Source layout and ownership

The 14 entries under `src/` are `lib.rs`, `error.rs`, `core`, `internal`, `client`,
`admin`, `devices`, `files`, `folders`, `local_api`, `managed`, `network`, `releases` and `sync`.
The 12 public modules expose those last nine domains plus `capabilities`, `raw` and
`operation`. Borrow `folders()`, `devices()`, `files()`, `sync()`, `local_sync()`,
`network()`, `admin()` and `upgrades()` from one `Client` to share connection state.

- H1 keeps the ready generation separate from an incomplete start. Under both
  locks verify the attempt, tree exit, device and selected program before recovery.
  A stopped CLI change needs reconciliation in the same generation.
- H2 binds a single managed upload to the owner, generation, location and target
  digest. Keep its receipt available before observing installation.
- H3 bounds the local archive copy and checks length and SHA-256. Extract only
  from the same private handle and retain only that verified copy.
- Reauthenticate after GUI credential changes. Share the lock and budget with
  the replacement connection and let the managed owner adopt it without reentry.
- Keep monitor policy in `src/managed/process.rs`. Clear inherited values and set
  `VSMONITORED=yes` on Linux and for non-helper Windows launches. Requalify this
  policy before changing the assertion `BASELINE_ENGINE_VERSION == "v2.33.2"`.

## Library scope

- Ship one framework-independent Rust crate on crates.io, source and development history on GitHub, English API docs and
  runnable examples. Keep the API async-only on the caller's Tokio runtime. Avoid blocking runtime threads while waiting. Use
  internal modules and feature flags such as `download`. Exclude a standalone CLI. Servers, desktop clients and tools use the
  same API. Callers choose roles, timing and order. Keep application login, business encryption, data formats, databases and
  deployment policy out of defaults and acceptance criteria.
- Control the official engine without reimplementing sync or its UI. Map every programmable free or licensed behavior in the
  [capability inventory](../capabilities.csv). Include behaviors discovered through the GUI.

| Area | Coverage to investigate |
| --- | --- |
| Programs | Versions, start, stop, restart, upgrade and attachment |
| Folders | Create, query, edit, remove, share details, permissions, join and invitations |
| Connectivity | Devices, discovery, explicit addresses, trackers, NAT, UDP, relays and status |
| Sync | Send and receive, pause and resume, rate limits, priority, scans, watchers, ignores and selection |
| Observation | File, folder, device and global state, progress, events, indexes and trees |
| Files | Browse, upload, download, move, rename, delete, preview, history, trash and restore |
| Maintenance | Conflicts, indexes, identity repair, reset, logs, errors and network diagnostics |
| Storage | Local, SMB, SFTP, FTP and WebDAV setup, execution, scheduling, conflicts and recovery |
| Administration | Global settings, defaults, management authentication, LDAP, official accounts and licenses |
| Other surfaces | Local-API, enterprise controls, official remote management and native helpers |

Distinguish configuration, resource reads and explicit system actions for language, QR codes, wallpaper, static
assets, metrics and opening folders. Count verified operations separately from routes, aliases and resources.

## API and outcomes

- Offer typed methods and reusable raw requests on the same management connection. Merge aliases only with identical
  parameters, permissions, data effects and completion criteria. Demonstrate combinations in examples first. Extract helpers
  only for repeated stable needs. Follow native relationships when generating, checking or joining shares. Report success,
  pending admission or failure. Expose native automatic acceptance and schedules as caller choices. Avoid onboarding policy.
- Separate implementation, tested environments and live eligibility in guides and capability queries. Record version,
  platform, configuration, interface prerequisites, license and upstream defects. Distinguish unknown, unsupported,
  unlicensed, unverified and defective behavior even on HTTP success or empty output.
- Validate typed inputs and external responses. Retain unknown fields and events where possible and represent unknown enum
  values explicitly. Patch only supplied fields. Coordinate same-resource writes within a client. Use upstream revisions or
  conflict handling between managers without promising cross-process locks or transactions. Separate saved, restart pending,
  effective and partially failed changes.
- Return matchable errors through `Result` for connection, HTTP, application body, authentication, authorization,
  compatibility, conflict, timeout and uncertain outcome. Keep useful upstream causes with secrets redacted. Ordinary failures
  must never panic or terminate the host.
- Provide handles for observable long tasks with progress and completion waits. Cancelling a wait leaves submitted work
  outstanding. Issue a separate stop only where supported. Bound retries to proven safe operations and reconcile uncertain
  mutations before any repeat. Let callers consume event streams. Offer bounded, disableable reconnect with cursors where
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
  docs and examples to meet their gates. Document every breaking change in a complete `0.1 → 0.2` migration guide for `0.2.0`.
  Maintain SemVer compatibility throughout `0.2.x`. Follow [release-and-packaging.md](release-and-packaging.md) for
  formatting, lint, builds, examples, documentation, licensing and package integrity. Keep current behavior and important
  changes documented. Publish only verified, sanitized research and synthetic examples.

## User-visible language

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
