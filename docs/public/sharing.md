# Sharing keys and folder registration

A sharing key lets VerySync join a folder share. An API key lets a caller
manage the selected instance. Keep both private and choose the key for the
task you intend. A new typed registration needs an addressable ID. Choose
an ID other than `.` or `..` when you create a folder. If VerySync proposes one
of those IDs when joining, check the invitation with its administrator before
retrying. Existing dot registrations can still be read.

The sharing API uses the official v2.33.2 engine to generate and
validate folder-sharing keys. `ShareKey` and the management `ApiKey` are distinct
types. Neither a key prefix nor a caller-chosen common folder ID determines
permission. Ordinary Debug omits keys and unknown credential-bearing fields;
`expose_secret()` and unknown-field getters require explicit access.

`folders().generate_share` returns a fresh read/write and read-only pair without
registering a directory. `folders().validate_share_key` checks the key on the selected
authenticated engine and returns its reported permission and proposed local
registration ID. Validation can reject a key with HTTP 200; that becomes
`Error::ShareKeyRejected`, retaining a bounded private diagnostic.

Build `JoinFolderOptions::new(prepared, path).paused(true)` with the validated
key and a target path. Save `options.folder_id()` privately before submitting.
If the reply is lost, look up that ID before considering another registration.

```rust,no_run
use verysync_sidecar::{Client, Result, folders::{JoinFolderOptions, JoinFolderResult}};

async fn register_key(client: &Client, options: &JoinFolderOptions) -> Result<JoinFolderResult> {
    client.folders().join(options).await
}
```

If you need to retain a failed submission alongside a later read, choose
`join_and_verify` **instead of** submitting `join`. Check `original` for the
attempt, `observed` for the registration and `observation_error` if the read
failed. A matching registration can coexist with an uncertain response.

```rust,no_run
use verysync_sidecar::{Client, OperationOptions, Result};
use verysync_sidecar::folders::{FolderConfigurationReport, JoinFolderOptions};

async fn register_and_check(
    client: &Client, options: &JoinFolderOptions, operation: OperationOptions,
) -> Result<FolderConfigurationReport> {
    client.folders().join_and_verify(options, operation).await
}
```

The proposed ID is local to the prepared registration. Generating keys and
validating the same key again can return different IDs. Keep the ID produced by
preparation; do not manually align two devices' folder IDs. Preparation is bound
to its authenticated target identity and cannot be submitted to another target.
The selected engine derives the stored read-only/read-write material from the
submitted key, using the actual native join route. Read-only validation and
readback do not expose a read/write key. Unknown reported permissions remain
inspectable but registration refuses to guess their meaning.

`folders().join` rejects a proposed `.` or `..` ID before sending a registration
request, since the item update and unregister routes cannot address those IDs.
It serializes this Client's modifications, checks fresh identity and
current configuration, reads target defaults and changes only explicit fields.
It rejects a colliding local ID, an already registered sharing group, and by
default an identical configured path string. Path matching does not resolve
aliases or symlinks. Independent clients and other writers still require
coordination: the upstream POST is an upsert, not an atomic create-if-absent.
Check `submitted_key_matches`, `read_only_key_matches` and `read_write_key_matches`. A false flag can represent pending
application, a changed result or another writer, and must be reconciled.

The return value establishes local registration readback. Its
`JoinPeerObservation::Unobserved` expressly supplies no remote peer, pending
acceptance or file-transfer verdict. No pending-acceptance state is invented
from an empty device list or idle folder. Rejection, registration and peer
observation remain distinct. The engine may require separate connectivity and
association configuration. Closing a borrowed Client does not unregister a
folder or stop its process. A cancelled/uncertain modifying operation is not
retried; inspect `options.folder_id()` and the actual key material first.

Dedicated native tests use real generated keys, engine-proposed distinct local
IDs and independent states. Separate controlled loopback setup demonstrates an
actual file reaching the read-only registration through those keys. That fixture
setup is not acceptance of typed device management, WAN discovery, relays,
multi-peer forwarding or every read-only edit conflict. Those have separate
functional and network gates. This API does not bypass account/license checks
or change sending/receiving settings based on assumed device roles.
