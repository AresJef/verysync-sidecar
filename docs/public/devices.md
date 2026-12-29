# Device configuration

Start with `client.devices().get(&peer)` for an existing registration.
Use `create` for a new remote peer or `update` to change selected settings.
Check connection state separately before assuming that a peer is reachable.

Device removal changes the registration without requesting file deletion. Use
`DeviceRemovalMode::DisconnectFirst { timeout }` to confirm disconnection before
removing the registration. With `DeviceRemovalMode::Direct`, verify the returned
configuration and check the connection separately. VerySync can accept a device
again while its sharing key is still valid.

`client.devices().list()` and `client.devices().get()` read the configured identities, including
the local identity. `devices().defaults()` reads the engine's current creation
template. A template can have an empty identity; a configured `DeviceConfig`
always contains a parsed `DeviceId`. Unmodeled configuration and defaults remain
available through `extra` and are omitted from ordinary debug output.

```rust,no_run
use verysync_sidecar::{Client, DeviceId, Result};
use verysync_sidecar::devices::{CreateDeviceOptions, DeviceCompression, DevicePatch, DeviceUpdate};

async fn register_paused(client: &Client, peer: DeviceId) -> Result<DeviceUpdate> {
    let settings = DevicePatch::default()
        .name("Dedicated peer")
        .addresses(vec!["tcp://127.0.0.1:42391".into()])
        .compression(DeviceCompression::Metadata)
        .paused(true);
    client.devices().create(&CreateDeviceOptions::new(peer).settings(settings)).await
}
```

Check both `requested_fields_match` and `configuration.paused` before
choosing to resume with `client.devices().set_paused(&peer, false)`. Keep
that second update separately. After an uncertain write, read the peer by
ID before deciding whether any change is still needed.

Addresses are engine protocol values, not filesystem paths. The library does
not resolve them or infer that they can connect. Compression readback preserves
unknown future strings; typed writes accept the known `Always`, `Metadata` and
`Never` choices. Changing these settings provides configuration evidence, not a
compression ratio or throughput guarantee.

Creation reads the actual defaults and preserves unspecified fields. It refuses
an existing ID before the upstream POST, which is an upsert. Client clones share
a mutation lock, but separate clients and external writers must coordinate.
`devices().update()` sends only explicit fields, rechecks the authenticated target
identity, and requires the remote ID to exist. Empty patches are rejected. These
remote-device mutations protect the connected instance's own identity.

`DeviceUpdate::requested_fields_match` compares requested settings with actual
readback. An acknowledgment or a matching snapshot does not prove connection,
disconnection, or completed synchronization. Device pause is independent of
folder and instance pause. The engine can also update peer names on connection
according to its separate name policy.

`devices().create_and_verify`, `devices().update_and_verify`, and
`devices().set_paused_and_verify` report the write and subsequent configuration
separately. An update that already matches can return without writing. Read
`original` for the preflight or submission result, `observed` for current
settings and `observation_error` for a failed check. For the pause workflow,
pass `None` to check configuration alone. Pass `Some(false)` to wait for
disconnection or `Some(true)` for connection. Check
`expected_connection_observed` before concluding the peer reached that state.

## Pause a peer and check disconnection

This requests a pause and waits for a disconnected entry within the operation
deadline. A missing connection entry cannot confirm disconnection.

```rust,no_run
use verysync_sidecar::{Client, DeviceId, OperationOptions, Result, devices::DeviceWorkflowReport};

async fn pause_peer(
    client: &Client, peer: &DeviceId, options: OperationOptions,
) -> Result<DeviceWorkflowReport> {
    client.devices().set_paused_and_verify(peer, true, Some(false), options).await
}
```

## Remove a registration

`devices().remove(&peer, DeviceRemovalMode::Direct, options)` sends a single
exact-ID DELETE with no deletion body or flag.
It then reads one configuration snapshot for device absence and remaining folder
associations. The library does not access local data paths. Local file retention
and actual disconnect behavior require independent native validation; another
writer can subsequently change configuration. Removing a peer does not send a
configuration change to the other instance.

A controlled v2.33.2 native run removed the peer once and observed its
disconnect, then observed the kernel registering it again and delivering a new
synthetic file after an explicit scan with the existing folder keys. Removing
a device record does not revoke those shared keys. Treat the returned absence
as a configuration snapshot. A durable peer-rejection policy needs separate
native capabilities and validation; the library does not add that policy to
this DELETE. That earlier observation used a 20-second window. It accepted a
disconnected remote connection snapshot or a native `DeviceDisconnected` event
for the same peer between deletion and the observation. A quick reconnection can
hide a disconnect between polls. The current release check for an actual
disconnect uses the explicit operation below. Both operations still require file
retention and normal shutdown in the applicable native tests.

No modifying request is automatically retried. Cancellation, a lost response,
or failed readback can leave an applied change: inspect the exact identity and
folder associations before deciding to retry. `MutationOutcomeUnknown` retains
that distinction. Ordinary diagnostics omit upstream payload values.

## Explicitly disconnect before deleting a registration

`devices().remove(&peer, DeviceRemovalMode::DisconnectFirst { timeout }, options)`
pauses only this peer if needed, requires a present native connection entry
reporting `connected=false`, then issues one DELETE and returns the configuration
snapshot. A missing connection row cannot confirm disconnection.
`options` sets the overall operation deadline. The positive `timeout` bounds
the disconnect-first sequence, including checkpoint saves, lock acquisition,
disconnection, deletion and readback. The earlier deadline applies.
The previous configuration in the result precedes the pause. No data path is
opened and no modification is retried. Cancellation/failure can leave the peer
paused or deleted; after a submitted modification, errors retain an unknown-outcome
wrapper. Callers must reconcile state before retrying.

This explicit operation does not revoke shared keys or promise the peer remains
disconnected after deletion. `DeviceRemovalMode::Direct` sends a single
DELETE without an implicit pause or rejection policy. Native acceptance of these
two semantics is recorded separately. The disconnect requirement belongs to the
explicit operation and still requires actual connection observation and retained
file bytes. The single-DELETE case requires its removal-time snapshot and retained
files, then separately observes native shared-key readmission and transfer of a
new canary. Previous single-DELETE disconnect failures remain historical negative
evidence; deletion alone is not a promise of disconnection or key revocation.

## Additional peer and default selections

`DeviceConfig::advanced_configuration()` and
`DeviceDefaults::advanced_configuration()` decode additional native settings
without another request. For `introduced_by`, an outer `None` means the field
was absent or `null`. An empty string gives `Some(IntroductionSource::None)`,
meaning explicitly no source. Other strings identify a device or preserve an
unknown native value. Omit `DeviceAdvancedPatch::introduced_by` to keep the
current source or pass `None` to clear it. Debug hides identities,
unknown text and other private values.

Pass a `DeviceAdvancedPatch` to `DevicePatch::advanced_configuration` to select
certificate name, introducer/removal policy, introduction source, native network
rules, automatic folder acceptance, outstanding request budget, untrusted-peer
flag, connection count, remote-name adoption, native self-classification or a
complete ignored-folder list.
The existing create, update, default and complete-snapshot APIs keep their
identity/existence guards and single-write behavior. Replacing the advanced
subpatch replaces only that selected group. The native `selfed` flag neither
changes a certificate identity nor proves official-account ownership.
If selected advanced values have an invalid native type after an acknowledged
device create or update, the result is `MutationOutcomeUnknown`. For a template
PATCH through `change_preferences`, inspect `PreferenceReport::original` and
`observation_error`. An acknowledged write with unreadable settings leaves
`current` absent and `completion()` unconfirmed. Reconcile before another write.

With VerySync v2.33.2 on the six standard macOS, Windows and Linux AMD64/ARM64
profiles, three isolated instances sharing one group verified native
introductions. The receiving instance added the third
device, recorded the trusted peer as its introduction source and added the
folder association after reconnecting. With `skip_introduction_removals(false)`,
the introducer's withdrawal removed the association and the introduced device
from the receiver. The test verified the existing file bytes and normal exits
of all three instances.

After the withdrawal and file checks, the regression pauses the fixture's peer
connections and confirms their disconnection before checking normal exits.
Other runs observed a graceful-shutdown timeout with active peer connections
after successful withdrawal on macOS ARM64 and Windows AMD64.

In a second three-instance run, the receiver kept the introduced device, its
source and its folder association with `skip_introduction_removals(true)`.
The setting was in place before the first connection. After withdrawal, the
receiver restarted with the same identity and received a new file from the
introducer in the fresh session.

A third run gave the receiver an explicit loopback address for the already
introduced device and established a direct connection. With the introducer's
folder paused, the receiver obtained a new file from that device and verified
its complete bytes. The original introduction source and folder association
remained present when the receiver configured the address.
`Capability::DeviceIntroduction` records this scope in `library_capabilities()`.
[Native workflow](https://github.com/AresJef/verysync-sidecar/actions/runs/44292513846)

```rust,no_run
use verysync_sidecar::{Client, devices::DeviceAdvancedPatch, DeviceId, devices::DevicePatch};

async fn choose_peer_preferences(
    client: &Client,
    peer: &DeviceId,
) -> verysync_sidecar::Result<verysync_sidecar::devices::DeviceUpdate> {
    let patch = DevicePatch::default().advanced_configuration(
        DeviceAdvancedPatch::default()
            .num_connections(2)
            .max_request_kib(4096)
            .auto_accept_folders(false),
    );
    client.devices().update(peer, &patch).await
}
```

Network-rule syntax is interpreted by the target. The SDK bounds the submitted
list and text without resolving addresses or changing the controller's routes.
Submitting a patch with `DeviceAdvancedPatch::ignored_folders(...)` through
`devices().update()` replaces the peer's entire ignored-folder list. Use
`folders().ignore_offer()` or `folders().unignore()` to preserve other entries
automatically. Unknown ignored-record fields are retained.

Configuration does not prove automatic introductions, accepted folder data,
certificate-name enforcement, encrypted transfers, active connection counts or
applied network restrictions. Those require independent native effects. On the
selected baseline, a template normalizes an introduction source to the empty
value even with a configured introducer. A configured peer can retain an explicit
valid introducer identity; inspect actual field matching instead of inferring
source inheritance.

## Recover a device-removal result after an interruption

Use a private receipt if your application might lose the reply or exit during
removal. Call `client.devices().prepare_removal(&peer, mode)` with the exact
remote ID. Choose `DeviceRemovalMode::Direct` for a single DELETE or
`DeviceRemovalMode::DisconnectFirst { timeout }` to pause the peer if needed
and confirm disconnection before deletion. An absent connection entry does
not confirm a disconnect.

Pass the single-use preparation to `devices().execute_removal()`.
The save callback records the intent before the operation and a checkpoint
before each possible write. If a save fails, the operation stops before the
next write. An earlier pause may already have taken effect. Save the returned
receipt separately. The receipt's submission status describes the one DELETE.
The preceding pause and disconnect are recorded by `device_removal_progress()`.
The explicit disconnect form checks the connection again after saving the
DELETE checkpoint. If the peer has reconnected or cannot be confirmed
disconnected, that call stops before deletion. An acknowledged DELETE and a
failed readback can appear in the same result. If a deadline expires while a
response body is incomplete, the receipt keeps any HTTP status already received.

With `execute_removal`, pass `Some(sink)` to save checkpoints. Passing
`None` skips those saves. If interrupted before you store a receipt, inspect
the peer, connection and folder associations directly before any new write.

To check the current registration, reopen the saved
`ControlOperationReceipt`, supply fresh connection options for the original
management device, and call `observe_device_removal()`. It reads the exact
peer's presence and remaining folder references. It leaves the original
request outcome intact. If the registration appears again, that is the current
state. Valid share keys can allow the peer to register again.

The [recovery example](../../examples/gui_listener_recovery.rs) runs the
write and readback in separate processes.

These commands use the 0.3.0 source checkout and its lockfile. For a new
consumer that accepts compatible 0.3.x updates, follow the [quick start](../../README.md#quick-start).

```sh
cargo run --locked --example gui_listener_recovery -- remove-device "$operation_dir" < "$remove_settings"
cargo run --locked --example gui_listener_recovery -- observe-device "$operation_dir" < "$observe_settings"
```

Use an existing private directory and send both JSON inputs over standard
input. Both need `endpoint`, `api_key` and `expected_device_id` for the
management device. The removal input also needs `peer_id`. Add
`disconnect_timeout_ms` to require the explicit disconnect sequence. The
observation input takes connection settings only. The example reports the
current registration and association count without displaying credentials or
folder IDs. A failed read before removal explains that the DELETE was never
sent. A complete HTTP 401 or 403 response to DELETE gives exit code 1 and
identifies the refusal. A status header with an incomplete reply gives exit
code 2. If VerySync acknowledged DELETE and the read failed, the write status
and any separate read HTTP status remain visible. The earlier peer pause is
also recorded when acknowledged. If a write may have taken effect, keep the receipt and check
the original device before sending any further changes.
