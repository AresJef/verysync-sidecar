# Explicit folder recovery

Identify which copy of the files you intend to keep. Reverting local changes
can replace tracked files on the receiving device. Overriding remote changes
can replace tracked files on connected devices with the sending folder's
version. Review both sides and save any files you need before making either
request. Check the affected files after a reply or interruption.

`folders().request_revert_local_changes` and `folders().request_override_remote_changes` send one
potentially destructive recovery request for an exact configured, unpaused
folder. They require the actual `receiveonly` or `sendonly` mode respectively.
The fixed engine constrains modes using its sharing permissions: the tested
RO key forces receive-only behavior, while a raw request to turn an RW-key
folder into receive-only reads back as `sendreceive`. A configuration request
does not establish that a mode changed. Query actual configuration before choosing an operation.

Reversion can replace a receiving folder's tracked local edits with the shared
version. Override can replace other peers' versions with the send-only folder's
current authoritative version. An empty successful response acknowledges the
request; it does not mean scanning, remote transfer or data recovery completed.
Observe actual `sync().local_changes`, need/status and the relevant complete files.
The fixed RO-key engine leaves an unindexed local addition intact while
reverting the tracked edit. This API does not promise a filesystem reset.

Review the first 100 entries without changing any files. Read subsequent
pages before deciding what to keep. Repeat the read after recovery.

```rust,no_run
use verysync_sidecar::{Client, FolderId, ListPage, Result, sync::SyncFilePage};

async fn review_edits(client: &Client, folder: &FolderId) -> Result<SyncFilePage> {
    client.sync().local_changes(folder, ListPage::new(1, 100)?).await
}
```

`folders().request_marker_repair` asks the engine to repair the selected folder's marker.
`MarkerRepairResult` preserves the actual success/error fields and unknown
metadata. The typed method rejects a false success flag or a nonempty error,
even when HTTP succeeds. Debug omits error text and unknown metadata because
they can contain private paths. Acknowledgement remains separate from a real
marker directory, restored scanning, intact data and retained sharing identity.
The caller must establish that the intended storage is present before requesting
marker repair. The SDK itself does not create, remove or inspect local paths,
replace keys, reset configuration or restart the engine automatically.

`folders().repair_marker_and_verify` takes the expected configured folder path.
It resolves the path through an unambiguous native local mount and reads the
marker directory through VerySync. A matching directory already in place
requires no repair write. After a repair, review the observed marker and folder
activity separately. When the target storage cannot be verified, the function
leaves the folder untouched. To confirm a resumed scan, observe its activity and
check the relevant files.

Only proceed once you have checked the storage and the expected path.

```rust,no_run
use verysync_sidecar::{Client, FolderId, OperationOptions, Result, TargetPath};
use verysync_sidecar::folders::MarkerRepairReport;

async fn repair_marker(
    client: &Client, folder: &FolderId, path: &TargetPath, options: OperationOptions,
) -> Result<MarkerRepairReport> {
    client.folders().repair_marker_and_verify(folder, path, options).await
}
```

For `repair_marker_and_verify`, read `original`, `marker_present` and
`folder_status` separately. If the marker check fails, inspect
`observation_error`. Only when `marker_present` is `Some(true)` or
`Some(false)` does the SDK check folder activity. A failure at this later
step appears in `status_error`. For `recover_and_verify`, compare
`before` and `current` even when `original` contains a submission error.
The file list limits verification. Recovery still targets the entire folder.

The direct requests perform a fresh identity and exact-folder preflight, share
the Client clone mutation lock, and have no automatic write retries. External
writers remain the caller's responsibility. An unexpected nonempty recovery
acknowledgement or malformed marker response after a possible write is
`MutationOutcomeUnknown`; read actual state before deciding what to do next.
These requests have no invented task ID, atomic rollback or peer-completion
guarantee. They operate on an explicitly selected running instance and do not
provide the file-history restoration API, which has a separate scope.

Native recovery evidence is collected with synthetic files, separate engine
identities and explicit private TCP peers. In particular, the fixed RO-key
engine can restore a locally deleted tracked file before an explicit revert;
that automatic effect must not be attributed to this method. Marker tests retain
the original marker as a backup and verify the same folder/key identity, intact
sample bytes and successful scanning after an explicit caller restart.


Use `folders().recover_and_verify` to request one native recovery and check
the files you name. Revert reads the receiving folder directly. Override
checks a reviewed sending folder and can verify files through explicitly
authorized receiving connections. Require receiver reads to prevent a write
when verification is unavailable. A best-effort request can proceed and shows
which files were observed. The native command affects the whole folder. Save
any edits you need before running it and check other affected files separately.
