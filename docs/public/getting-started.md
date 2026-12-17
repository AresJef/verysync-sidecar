# Getting started

`verysync-sidecar` controls the official VerySync program through an explicit
management connection. The official synchronization engine remains a separate
program with its own license. The crate does not download or start it when added
as a dependency or compiled. This release's `Client` borrows a running instance;
dropping it leaves that instance running.

For a first connection, use the address and API key of a running test instance.
Read the device identity and status before making any changes. When you later
submit a change, an accepted reply confirms that VerySync received it. Read back
the settings to check what changed. A file or scan result needs its own observation.

Select the 0.2 series once published, or use the local path instructions below.

```toml
[dependencies]
verysync-sidecar = "0.2.0"
```

During local development a path dependency or reviewed pinned Git revision can
be used. Rust 1.89
or later and a caller-owned Tokio runtime with I/O and timers
are required. The validated engine baseline is exactly **v2.33.2**; changing it
requires an explicit `VersionPolicy::AllowUnverified` choice.

## Choose a dedicated instance

If you are using the unreleased 0.2.0 package, follow [the first-use tasks](first-success.md)
to connect, manage a process, or deliver one file from an empty Rust project.

For learning and integration tests, prepare an independent official v2.33.2
instance with its own state directory, device identity, management credentials,
explicit communication address and synthetic files. Do not point experiments at
an instance containing real data. Obtain the API key and device ID from that
chosen instance; the crate never discovers another running instance.

Use `ManagementEndpoint::unix_socket(PathBuf)` for an absolute Unix socket, or
`ManagementEndpoint::http(url)` for an explicit HTTP(S) base URL. Private LAN
addresses and reverse-proxy base paths are accepted. URL user information,
queries and fragments are rejected. HTTPS verifies the server certificate and
hostname. The 0.1.1-rc.2 tests on all six standard native profiles exercised the
fixed engine's own HTTPS listener, authenticated takeover with the selected
certificate, restart and reconnection. A separate fixture covers caller-provided
reverse proxies. Use the trust configuration for your selected endpoint.
[Native test run](https://github.com/AresJef/verysync-sidecar/actions/runs/44998190581)

Keep API keys out of command arguments, logs and source. The examples read
`VERYSYNC_EXAMPLE_API_KEY` from their environment. Set it locally through a hidden
terminal input or your own secret manager; do not send the key in a chat.

## Connect and inspect

```rust
use std::path::PathBuf;
use verysync_sidecar::{ApiKey, Client, ConnectOptions, DeviceId, ManagementEndpoint};

async fn connect_dedicated(
    socket: PathBuf,
    key: String,
    expected_id: &str,
) -> verysync_sidecar::Result<Client> {
    let options = ConnectOptions::new(
        ManagementEndpoint::unix_socket(socket)?,
        ApiKey::new(&key)?,
    ).expected_device_id(DeviceId::parse(expected_id)?);
    Client::connect(options).await
}
```

Connection reads the version and identity before returning. `instance()` keeps
that handshake snapshot. `version()` and `system_status()` perform fresh reads;
a fresh system identity must still match. A version read does not reset the
handshake version policy. Reconnect after replacing or upgrading the engine.

`capabilities()` is a synchronous snapshot with no new requests. Library
implementation, historical validation, current version/platform/transport
coordinates and unprobed instance permissions/licenses are separate. Matching
coordinates do not certify the current OS version or network. Consult each
entry's actual evidence scope.

## Register and control a folder

Compose local paths with `Path`/`PathBuf` and native `join` operations, then use
`TargetPath::local`. For another target OS, use `TargetPath::remote` with an
explicit `PathStyle`; the controller does not normalize remote paths. A path
that cannot be represented by the management protocol fails without lossy
conversion. Folder IDs remain opaque values.

```rust
use std::path::PathBuf;
use verysync_sidecar::{Client, folders::CreateFolderOptions, folders::FolderConfig, FolderId, TargetPath};

async fn register_paused(
    client: &Client,
    id: &str,
    local_path: PathBuf,
) -> verysync_sidecar::Result<FolderConfig> {
    let options = CreateFolderOptions::new(
        FolderId::parse(id)?, TargetPath::local(local_path),
    ).paused(true);
    client.folders().create(&options).await
}
```

Creation retains upstream defaults and rejects existing IDs and identical
configured path strings by default. An explicit `allow_shared_path(true)` permits
an intentional identical string. Symlinks, case aliases and independent writers
are not part of that check. The upstream POST is an upsert, so coordinate other
writers; the precheck is not an external atomic transaction.

`folders().list()` and `folders().get(&id)` read exact current folder configuration.
`folders().update` with `FolderPatch` sends only explicit label/pause fields.
`folders().create_and_verify` and `folders().join_and_verify` return the original
reply alongside a check of the specified registration. They keep an existing
ID out of the creation path. Check actual folder activity and peer delivery
with the corresponding observation APIs.
`folders().set_paused` and `folders().set_paused` change only folder-level pause configuration.
Use `folders().set_paused_and_verify` to check the same folder and skip a write if
its pause setting already matches. You can also select a runtime state to wait
for. Read `completion()` to see whether the configured flag and the requested
activity were both observed. The fixed native release can return an empty
activity state for a paused folder. In that case a matching pause flag alone
leaves a requested activity check unconfirmed.
Check each `FolderUpdate::requested_fields_match` and its actual configuration;
false can mean pending application or another writer's change.

`folders().remove_keep_files` sends only the configuration DELETE, with no file
deletion switch or body. Check `FolderRemoval::configuration_absent` after the
write. A missing ID is an error. The library does not inspect or delete local
files; fixed-engine tests separately verify retained directories and hashes.
Use `folders().unregister_and_verify` for a bounded operation that skips the
DELETE when the folder is already absent. Its report gives the original reply
and the readback separately. Check the selected device's files independently
when you need evidence of retention.

## Interpret observations and failures

Configuration acknowledgment/readback, directory preparation, runtime activity,
indexed counts and actual peer/batch completion are different observations.
`folders().status` preserves optional metrics and unknown activity strings. In the
fixed baseline, a paused folder can report an empty state and zero counters;
`Unknown("")` is retained and must not be interpreted as completed work.

Each request has a complete-response deadline and a bounded buffered body.
Multi-request operations can take longer than one request deadline. Errors
distinguish authentication, ambiguous access denial, HTTP, typed schema and
known error-only body envelopes. The fixed engine's verified `code: 3000`
commercial refusal is `LicenseRequired` even when HTTP status is 200; it is not
a completed operation. Raw requests still retain the exact raw response for
explicit caller interpretation. Diagnostic bodies and raw headers may contain
secrets and require explicit inspection before logging.

After `MutationOutcomeUnknown`, read the exact ID before choosing to retry.
Dropping a future stops waiting and produces no result; already sent work can
still apply. The crate never retries modifying requests. The fixed engine's
state may need reconciliation even when the caller saw a timeout.

`raw_request` preserves every HTTP status, duplicate headers and exact bounded
bytes, with caller-declared read-only or possibly modifying effects. A raw HTTP
response requires protocol/business interpretation by the caller. Raw transport
does not make an unimplemented typed feature supported.

## Run the examples

Build them explicitly with `cargo build --examples --locked`. For a chosen
dedicated instance, run the compiled `connect_existing`, `folders().create` or
`manage_existing` executable. Pass arguments as separate native arguments;
replace the placeholders below with your chosen values.

```text
connect_existing <http|socket> <address> [expected-device-id] [folder-id]
create_folder <http|socket> <address> <expected-device-id> <new-folder-id> <absolute-local-target-path>
manage_existing <http|socket> <address> <expected-device-id> <new-folder-id> <absolute-local-target-path>
```

The complete management example registers paused, updates a label, confirms
resume/pause configuration and unregisters while retaining files. It reports
configuration readbacks and does not claim peer-transfer completion. It leaves
the explicitly chosen engine running.

For an SDK-owned process, see [Managed instances](https://github.com/AresJef/verysync-sidecar/blob/v0.1.1/docs/public/managed-instances.md). For
changes and progress, see [Event subscriptions](https://github.com/AresJef/verysync-sidecar/blob/v0.1.1/docs/public/events.md) and
[Long-running operations](https://github.com/AresJef/verysync-sidecar/blob/v0.1.1/docs/public/long-running-operations.md). The crate also provides
explicit [peer and sharing controls](https://github.com/AresJef/verysync-sidecar/blob/v0.1.1/docs/public/sharing.md),
[file downloads](https://github.com/AresJef/verysync-sidecar/blob/v0.1.1/docs/public/file-transfers.md) and [program upgrades](https://github.com/AresJef/verysync-sidecar/blob/v0.1.1/docs/public/program-upgrades.md).
The linked guides explain each action for the published 0.1.1 release.

The six standard native profiles for VerySync v2.33.2 include macOS, Linux
and Windows on AMD64 and ARM64. The tests exercised Unix sockets on macOS
and Linux, selected loopback HTTP setups, and the fixed engine's native HTTPS
listener described above. Check [Platform validation](https://github.com/AresJef/verysync-sidecar/blob/v0.1.1/docs/public/platform-validation.md)
for the tested system builds, controller/engine pairings and additional
environments. Authorized Local-API writes, Pro features and official enterprise
control have their own [scope and prerequisites](https://github.com/AresJef/verysync-sidecar/blob/v0.1.1/docs/public/licenses.md).
