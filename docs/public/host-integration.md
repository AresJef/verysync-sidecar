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
verysync-sidecar = "0.2.0"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tokio = { version = "1.54", features = ["macros", "rt-multi-thread", "time", "sync"] }
```

Cargo can select a compatible 0.2.x version. To reproduce 0.2.0, verify that
version in your application's `Cargo.lock` and keep the lock for later builds.
Set `VSS_SOURCE` to the source root at **the same revision as this guide**.
It supplies only example files. The published 0.2.0 archive predates these
hosts. Keep the shared connection module alongside the examples as shown.

```sh
mkdir -p examples/common
cp "$VSS_SOURCE/examples/common/host_connection.rs" examples/common/
cp "$VSS_SOURCE/examples/diagnose_instance.rs" examples/
cp "$VSS_SOURCE/examples/desktop_events.rs" examples/
cp "$VSS_SOURCE/examples/owned_service.rs" examples/
cargo generate-lockfile
cargo update -p verysync-sidecar --precise 0.2.0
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

```json
{"endpoint":"<endpoint>","api_key":"<api-key>","expected_device_id":"<device-id>"}
```

The shared reader in `examples/common/host_connection.rs` rejects missing,
duplicate or unknown fields and invalid types. H1 alone accepts an optional
`folder_id` string in the same object. Validate it before connecting. After
checking the fixed version and expected identity, H1 reads fresh system
status and, if selected, calls `client.folders().status(&id)`. Print
`Diagnosis complete.` only if all requested reads succeed.
Neither borrowed host changes settings or stops the engine.

## H2 Desktop events

Use the three required connection fields above without `folder_id`.

```sh
cargo run --locked --example desktop_events
```

Establish a standard [event subscription](events.md) with a bounded queue
and one reconnect attempt. Print `Subscribed.` after establishing the initial
cursor. On a retryable disconnect, report `Gap.` and let the subscription
recover from the same position. A disconnect alone advances no sequence ID.
Report `Reconnected.` when the stream reconnects. A reconnect does not fill
a missing sequence range. Refresh the affected view after a gap before
trusting later updates. After the first event, print
`Event received.` and close the subscription. A real desktop application
should persist a cursor only after processing the corresponding item and
any required refresh. Closing the view should close its subscription.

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

Keep stdin open while the service runs. The host prints `Ready.` after
authenticated readiness. A separate blocking reader accepts `stop` on a line
or EOF to request shutdown. The host prints `Stopped.` only after unforced
exit 0, process-tree termination and state release. Keep the state for reuse.

If the engine exits with code 3 before shutdown dispatch, confirm an unforced exit,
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
| F5 · Private state already in use | `State busy.` | Leave the owner running. Wait for its confirmed shutdown or choose fresh private state with a separate identity. Never remove a live lock. |
| F6 · Engine exited with code 9 after readiness | `Unexpected engine exit.` | Do not restart automatically. Verify tree exit and state release, investigate the failure privately and decide whether a new start is safe. |
