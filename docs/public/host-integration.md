# Integrate VerySync into a Rust host

Choose a read-only CLI for a one-time check, a desktop subscription for
updates, or an owned service when your application controls the process.
Use a dedicated VerySync v2.33.2 instance and synthetic data. For a first
connection, see [Getting started](getting-started.md) and the
[first project walkthrough](first-success.md).

## Build the three hosts

Create an empty Rust binary project with Rust 1.89 or later. Use edition 2021,
`rust-version = "1.89"` and `resolver = "3"` under `[package]`. Replace the
empty dependencies section in `Cargo.toml`.

```toml
[dependencies]
verysync-sidecar = "0.3.0"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tokio = { version = "1.54", features = ["macros", "rt-multi-thread", "time", "sync"] }
```

For a compatible 0.3.x first build, copy the files below and run
`cargo build --examples` without a lock requirement. To reproduce 0.3.0, run
the full block. Keep the resulting `Cargo.lock` for subsequent locked runs.
Set `VSS_SOURCE` to the source root at **the same revision as this guide**.
It supplies only example files. Keep the shared connection module alongside the examples as shown.

```sh
mkdir -p examples/common
cp "$VSS_SOURCE/examples/common/host_connection.rs" examples/common/
cp "$VSS_SOURCE/examples/diagnose_instance.rs" examples/
cp "$VSS_SOURCE/examples/desktop_events.rs" examples/
cp "$VSS_SOURCE/examples/owned_service.rs" examples/
cargo generate-lockfile
cargo update -p verysync-sidecar --precise 0.3.0
cargo build --locked --examples
cargo run --locked --example diagnose_instance -- --help
cargo run --locked --example desktop_events -- --help
cargo run --locked --example owned_service -- --help
```

Each host exits with **0** on success or `--help`, **2** for invalid input,
and **1** for a runtime or recovery failure. Pass `--help` alone for usage
without network or process activity. Write fixed status lines to stdout and
diagnostics to stderr. Flush readiness messages before waiting for input.
Report invalid input as `Invalid input.` before any engine or network activity.
Keep credentials, identifiers, paths, payloads and raw errors out of logs.

## H1 CLI diagnosis

Run the diagnostic without arguments.

```sh
cargo run --locked --example diagnose_instance
```

For both H1 and H2, send one UTF-8 JSON line on private standard input.
Replace the placeholders privately with the management URL, API key and
independently trusted device ID. Never pass the key as an argument.
Use HTTP with a literal loopback IP and an explicit port from 1 through 65535,
for example `http://127.0.0.1:49152` or `http://[::1]:49152`. All three hosts
reject hostnames, non-loopback addresses and port zero before connecting.

```json
{"endpoint":"<endpoint>","api_key":"<api-key>","expected_device_id":"<device-id>"}
```

The shared reader in `examples/common/host_connection.rs` rejects missing,
duplicate or unknown fields and invalid types. H1 alone accepts an optional
`folder_id` string in the same object. Close stdin after the H1 line. After
checking the fixed version and expected identity, H1 reads fresh system
status and, if selected, calls `client.folders().status(&id)`. Print
`Diagnosis complete.` only if all requested reads succeed.
Neither borrowed host changes settings or stops the engine.

## H2 Desktop events

Use the three required connection fields above without `folder_id`.

```sh
cargo run --locked --example desktop_events
```

Keep stdin open after the JSON line. By default the standard
[event subscription](events.md) starts at the current position. To resume,
add a field such as `"resume_after":{"engine_started_at":"2026-01-01T00:00:00Z","last_id":7}`.
Use the exact nonblank start time and last processed sequence number from
a standard cursor for the expected device. The number must be an integer
from 0 through 9223372036854775806. Omit the field if no start time is available.
The host validates the cursor with `ManagementEventSource::new(source, Some(cursor))` before connecting.

After `Subscribed.`, the host keeps consuming events through a bounded queue.
Each `Events applied: N.` line counts one more event in this run, starting at 1.
Every `Gap.` marks the view stale, including the initial
`ResumedContinuityUnverified` notice on resume. The view reads
`client.system_status()` and prints `Refreshed.` before acknowledging the gap.
A failed refresh ends the run without advancing the processed cursor.
The subscription allows one reconnect attempt. `Reconnected.` reports
restored connectivity and adds nothing to the count.

The host keeps its processed cursor in memory. Save it privately in a real
application only after the view acknowledges the update. Send `stop` on a
line or close stdin to finish, even when idle or waiting for the view.
The host closes the subscription and joins the consumer before printing
`Stopped.`. Pending updates may remain unacknowledged.

## H3 Owned service

Run the following command with absolute paths to a verified program and a
new private state directory under an existing private parent. Choose an
unused explicit loopback HTTP port. See [Managed instances](managed-instances.md)
for ownership and permissions.

Obtain `PROGRAM_SHA256` from an independently trusted preparation receipt
for the selected platform. Use `binary_sha256` for the unpacked executable.
The release archive's `archive_sha256` covers different bytes. Never derive
the expected value from the untrusted file being checked.

```sh
cargo run --locked --example owned_service -- "$PROGRAM" "$PROGRAM_SHA256" "$PRIVATE_STATE" "$LOOPBACK_URL"
```

Validate all four arguments before file or network I/O. Decode exactly 64
ASCII hexadecimal digits (either case) into `[u8; 32]`. Reject malformed
input with exit 2 without opening state or starting a child. Bind that digest
with `LocalProgram::expected_sha256` before constructing `ManagedOptions`
and calling `ManagedInstance::start`. A mismatch stops startup before any
program execution. Print `Program digest mismatch.` and exit 1. State
preparation may already have occurred, so retain the directory for inspection.

Check `failure.dispatch()` alongside `failure.cause()` on startup failure.
Before dispatch, `State busy.` identifies the library lease and
`Engine lock held.` identifies the native lock. Leave both locks intact.
For `Engine startup failed after dispatch.` or `Engine startup dispatch uncertain.`,
verify process and state ownership before considering another start.

Keep stdin open while the service runs. The host prints `Ready.` after
authenticated readiness. A separate blocking reader accepts `stop` on a line
or EOF to request shutdown. The host prints `Stopped.` only after unforced
exit 0, process-tree termination and state release. Keep the state for reuse.

A shutdown request takes priority over a simultaneous exit. Once the host
requests shutdown it never restarts, even if the engine exits with code 3
before the shutdown request reaches the transport. An unconfirmed shutdown
or a dispatched request followed by an abnormal exit reports
`Shutdown could not be confirmed.`. A confirmed nonzero exit before dispatch
reports `Unexpected engine exit.`.

If the engine exits with code 3 before the host requests shutdown,
confirm an unforced exit,
a stopped tree and released state before calling `restart(None, options)`
**once**. Confirm readiness and the same device identity before printing
`Restarted.`. A second code 3 or failed recovery ends the host with code 1.
Never loop on startup or replay an uncertain write.

## Troubleshoot a failed run

Each failure below ends the host with code 1. Use the fixed diagnostic to
choose the next action. Keep the original private state and last processed
cursor until you have established what happened.

| Case | Diagnostic | Recovery |
| --- | --- | --- |
| F1 · HTTP 401 during connection | `Authentication failed.` | Check the chosen endpoint and obtain the correct key from its owner before reconnecting. |
| F2 · Unexpected device | `Device mismatch.` | Stop before further reads. Verify the endpoint and expected ID independently. Never adopt the returned ID automatically. |
| F3 · Established stream exhausted its reconnect budget | `Reconnect budget exhausted.` | Restore connectivity, check identity and refresh current state. Resume from the last processed cursor only if it still applies. |
| F4 · HTTP 403 on the next event poll after subscription | `Event access denied.` | Treat access denial as terminal even with a retry left. Leave the cursor unchanged, omit the response body and check permissions with the owner. |
| F5 · Library lease already held | `State busy.` | Leave the owner running. Wait for its confirmed shutdown or choose fresh private state with a separate identity. Never remove a live lock. |
| F6 · Engine exited with code 9 after readiness | `Unexpected engine exit.` | Do not restart automatically. Verify tree exit and state release, investigate the failure privately and decide whether a new start is safe. |
