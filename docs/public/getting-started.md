# Connect to a running instance and register a folder

Use a `Client` when someone else owns the running VerySync process. You need
its management address, API key and an independently confirmed device ID.
Dropping the client leaves the engine running. To start and stop your own
copy, follow [the owned instance example](first-success.md#start-and-stop-your-own-instance).

## Add the SDK

Add the published crate to your application's `Cargo.toml`. Cargo can resolve
a compatible 0.3.x release on your first `cargo build`. To reproduce 0.3.0, run
`cargo update -p verysync-sidecar --precise 0.3.0`, then check your application's
`Cargo.lock` for that exact version and build with `--locked`.

```toml
[dependencies]
verysync-sidecar = "0.3.0"
```

Rust 1.89 or later and a caller-owned Tokio runtime with I/O and timers
are required. The validated engine baseline is exactly **v2.33.2**; changing it
requires an explicit `VersionPolicy::AllowUnverified` choice.

## Choose a dedicated instance

Follow [the first-use tasks](first-success.md) to connect, manage a process,
or deliver one file from an empty project. For those tasks, `VSS_SOURCE`
selects examples from the 0.3.0 archive. For [host integration](host-integration.md),
use examples from the same revision as that guide. See the
[local development instructions](first-success.md#local-development) for a path dependency.

For learning and integration tests, prepare an independent official v2.33.2
instance with its own state directory, device identity, management credentials,
explicit communication address and synthetic files. Do not point experiments at
an instance containing real data. Obtain the API key and device ID from that
chosen instance; the crate never discovers another running instance.

Use `ManagementEndpoint::unix_socket(LocalAbsolutePath)` for an absolute Unix socket, or
`ManagementEndpoint::http(url)` for an explicit HTTP(S) base URL. For a reverse proxy, include its base path. The SDK preserves the
supplied prefix without adding a trailing slash. Omit URL user information,
queries and fragments. HTTPS checks the certificate and hostname. Configure
[trust and proxies](management-transport.md) for the chosen connection.

Keep API keys out of command arguments, logs and source. The three command-line examples below read
`VERYSYNC_EXAMPLE_API_KEY` from their environment. Set it locally through a hidden
terminal input or your own secret manager; do not send the key in a chat.

## Connect and inspect

Copy this function into your application and await
`connect_dedicated(url, key, expected_id)` on your Tokio runtime. Pass the ID
you obtained from the owner. A mismatch stops the connection before the
function returns a usable client.

```rust
use verysync_sidecar::{ApiKey, Client, ConnectOptions, DeviceId, ManagementEndpoint};

pub async fn connect_dedicated(
    url: &str,
    key: &str,
    expected_id: &str,
) -> verysync_sidecar::Result<Client> {
    let endpoint = ManagementEndpoint::http(url)?;
    let options = ConnectOptions::new(endpoint, ApiKey::new(key)?)
        .expected_device_id(DeviceId::parse(expected_id)?);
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

In a separate module, add this function for an engine on the same host.
Await `register_paused(&client, "demo", directory)` with a fresh folder ID
and a native absolute directory path. A successful call returns the folder
configuration read back from the device.

```rust
use std::path::PathBuf;
use verysync_sidecar::{
    folders::{CreateFolderOptions, FolderConfig},
    Client, FolderId, LocalAbsolutePath, TargetPath,
};

pub async fn register_paused(
    client: &Client,
    id: &str,
    directory: PathBuf,
) -> verysync_sidecar::Result<FolderConfig> {
    let path = TargetPath::local(LocalAbsolutePath::new(directory)?);
    let options = CreateFolderOptions::new(FolderId::parse(id)?, path).paused(true);
    client.folders().create(&options).await
}
```

Creation retains upstream defaults and rejects existing IDs and identical
configured path strings by default. An explicit `allow_shared_path(true)` permits
an intentional identical string. Symlinks, case aliases and independent writers
are not part of that check. The upstream POST is an upsert, so coordinate other
writers; the precheck is not an external atomic transaction.

### Choose the next check

| Goal | Call on `client.folders()` | What to inspect |
| --- | --- | --- |
| Find a registration | `list()` or `get(&id)` | Compare the exact ID and target path. |
| Check a new registration | `create_and_verify` or `join_and_verify` | Inspect the original reply and the registration separately. Check peer delivery at the receiver. |
| Edit a label or pause flag | `update` with a `FolderPatch` | Compare `requested_fields_match` with the returned configuration. Another writer may have changed it. |
| Verify an edit | `update_and_verify` with the folder ID, patch and `OperationOptions` | Matching fields skip the write. Inspect the report for the original reply and the current fields separately. |
| Pause or resume | `set_paused(&id, true)` or `set_paused(&id, false)` | For an activity check, use `set_paused_and_verify` and inspect `completion()`. It skips a matching write. |
| Unregister | `remove_keep_files` or `unregister_and_verify` | Check that the registration disappeared, then inspect files independently. Only the verified workflow skips an already absent ID. |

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

After `MutationOutcomeUnknown`, [read the exact ID](error-handling.md) before considering another write.
Dropping a future stops waiting and produces no result; already sent work can
still apply. The crate never retries modifying requests. The fixed engine's
state may need reconciliation even when the caller saw a timeout.

Build a `RawRequest` with the method, path components and explicit request effect. Pass it by value to `Client::raw_request`. The response preserves every HTTP status, duplicate headers and exact bounded
bytes, with caller-declared read-only or possibly modifying effects. A raw HTTP
response requires protocol/business interpretation by the caller. Declare any request that can change state as `MayModify`, even for GET.
Raw transport does not make an unimplemented typed feature supported.

## Run the examples

From the unpacked crate or matching source checkout with its supplied `Cargo.lock`, build the examples with
`cargo build --examples --locked`. For a dedicated instance, run the compiled `connect_existing`, `create_folder` or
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

For an SDK-owned process, see [Managed instances](managed-instances.md). For
changes and progress, see [Event subscriptions](events.md) and
[Long-running operations](long-running-operations.md). The crate also provides
explicit [peer and sharing controls](sharing.md),
[file downloads](file-transfers.md) and [program upgrades](program-upgrades.md).

The six standard native profiles for VerySync v2.33.2 include macOS, Linux
and Windows on AMD64 and ARM64. The tests exercised Unix sockets on macOS
and Linux, selected loopback HTTP setups, and the fixed engine's native HTTPS
listener. Check [Platform validation](platform-validation.md)
for the tested system builds, controller/engine pairings and additional
environments. Authorized Local-API writes, Pro features and official enterprise
control have their own [scope and prerequisites](licenses.md).
