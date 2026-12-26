# Watch folders or wait for an owned exit

Use `client.folders().observe` to watch one folder on a management connection. Supply an optional peer when you also need the completion percentage that VerySync reports for that peer. This watch reads the engine's index and event stream. It does not open files, scan the folder, start a transfer, or change settings.

The first snapshot is available from `watch.snapshot()`. It records when the reads began and when the identity checks finished. Folder status and peer completion come from separate native reads. They can describe different moments. The event subscription starts before these reads, so updates that arrive while the snapshot is being read can still reach the caller. An event's position identifies where reading can continue. It does not identify the exact moment represented by the snapshot or a server task. VerySync does not supply a task ID for this watch.

```rust,no_run
use std::time::Duration;
use verysync_sidecar::{Client, Error, sync::EventOptions, FolderId, Result};

async fn watch_once(client: &Client, folder: &FolderId) -> Result<()> {
    let policy = EventOptions::default().queue_capacity(8)?;
    let mut watch = client.folders().observe(folder, None, policy).await?;
    match watch.next_within(Duration::from_secs(2)).await {
        Ok(Some(update)) => {
            // Handle the update and check its refresh result before using the snapshot.
            let _ = (&update.item, &update.refresh, watch.snapshot());
            // Save watch.position() only after handling the update.
        }
        Ok(None) | Err(Error::Timeout { .. }) => {}
        Err(error) => return Err(error),
    }
    watch.close().await?;
    Ok(())
}
```

## Read gaps and continue from a saved position

The queue is bounded. A slow reader can cause gaps in the engine's available history. The watch delivers the gap explicitly and rereads only its selected folder and optional peer. An update identified as belonging to another folder can advance the shared stream position without reading that folder. If a refresh fails, the update still arrives and the last successful snapshot stays available. A later successful refresh gives you current state. The gap still describes history you did not see. If VerySync reports a
different start time while you handle an older event, the watch delivers that
event with a failed refresh. The stream's later restart gap marks when it began
reporting the new engine's state.

Save `FolderObservationPosition` in a private location after you handle an update. It supports Serde and contains the selected folder, optional peer, and consumed event cursor. It carries no endpoint or credential. At restart, reconnect with the intended address, trust settings, and fresh credentials, then pass that position to `client.folders().resume_observation` with a new event policy. Resume checks the stored source and device against the connection. The first notice explains why the history since the saved position remains uncertain.

Use `next_within` to give one wait a deadline. If it times out while handling a pending update, the delivered position stays put. Call `next_within` again to continue that update, or `close` to end reads from this watch. Closing or dropping the watch leaves the program and any existing synchronization work running. If you close before handling a buffered update, save the last delivered position.

The `observe_control` example opens a watch, waits for one update and saves a position. Run `cargo run --example observe_control -- --help` for both forms. Give each run a new position file in a directory you control. Send the host's private JSON on standard input to keep the API key out of command-line arguments. A second process can continue with the saved position and newly supplied credentials.

## Watch several folders on one connection

Use `client.folders().observe_many(starts, options)` for a fixed group. Each
reader sees the **entire** Standard event stream and has its own position.
Only the status snapshot is specific to the selected folder. For completion
on a particular peer, keep using `observe` with that peer.

The group returns one reader per start in input order. Duplicate folder IDs
share a snapshot but count separately toward the member limit. Use
`Current(folder)` to start at the live handoff, excluding startup history.
You can mix in `Resume(position)` for saved Standard positions from this device
without a peer. Each resumed reader first receives a continuity warning.
The group reads at most one bounded history tail, so replay can have gaps.
If a nonempty tail ends before the observed head, opening the group fails
with `Error::InvalidResponse`.

```rust,no_run
use verysync_sidecar::{Client, FolderId, Result};
use verysync_sidecar::folders::{
    FolderObservationGroupOptions, FolderObservationStart, SharedFolderRefresh,
};

async fn initial_status(client: &Client) -> Result<()> {
    let starts = [
        FolderObservationStart::Current(FolderId::parse("sample-photos")?),
        FolderObservationStart::Current(FolderId::parse("sample-notes")?),
    ];
    let options = FolderObservationGroupOptions::default().ring_capacity(512)?;
    let (group, readers) = client.folders().observe_many(starts, options).await?;
    for reader in &readers {
        let state = reader.snapshot();
        match state.refresh {
            SharedFolderRefresh::Read => {
                if let Some(snapshot) = state.snapshot {
                    println!("Status observed at {:?}", snapshot.observed_at);
                }
            }
            SharedFolderRefresh::NotReported => eprintln!("Folder status unknown"),
            SharedFolderRefresh::Failed(error) => eprintln!("Refresh failed: {error}"),
            _ => eprintln!("Unrecognized refresh outcome"),
        }
    }
    group.close().await
}
```

Keep the `FolderObservationGroup` alive while consuming the readers. Dropping
it stops the whole group. Call `group.close().await` to cancel reads and wait
for cleanup. Dropping the last reader also stops polling. You cannot add or
replace readers in place. To change membership or restore a dropped reader,
open a new group with the desired starts. Closing a group leaves VerySync running.

### Interpret a batch snapshot

The initial read and each full refresh use three GETs for the group. The SDK
checks system status before and after `/rest/batch/db/status` to detect a
change in engine start time. These reads are not atomic. For large folder
sets, size `ConnectOptions::response_limit` for the full batch response when
connecting, even if only a few folders interest you.

The first matching folder event, upstream gap, reconnect or resync request
opens a fixed window. Further triggers share the batch without extending the
deadline. After the last reader for a folder drops, its events still reach
other readers but no longer trigger a refresh. Only one batch runs at a time.
Set `refresh_coalesce_window` between 10 ms and 5 s (default 50 ms). This window does not bound network latency.

`reader.snapshot()` returns the latest `SharedFolderSnapshot` independently of
event delivery. It can run ahead of the reader or still reflect an older batch.
Check `refresh` first. Only `Read` confirms inclusion in the latest batch.
After `NotReported` or `Failed`, the last successful snapshot may be stale or
absent. An omitted row does not establish that the folder was deleted.

### Recover a lagged reader

After [a local ring overflow](events.md#share-standard-events-across-folders),
call `resync().await` on the paused reader. The group records a position
immediately before the fresh batch and retains subsequent events for rejoining.
On `Resumed`, apply the returned snapshot and only then persist `current` in
place of `previous`. This restores a view of state without recreating lost events.

```rust,no_run
use verysync_sidecar::Result;
use verysync_sidecar::folders::{SharedFolderObservation, SharedFolderResyncOutcome};
use verysync_sidecar::operation::{FolderObservationPosition, FolderObservationSnapshot};

async fn recover(
    reader: &mut SharedFolderObservation,
    apply_and_save: impl FnOnce(&FolderObservationSnapshot, &FolderObservationPosition) -> Result<()>,
) -> Result<()> {
    if reader.needs_resync() {
        match reader.resync().await? {
            SharedFolderResyncOutcome::Resumed { snapshot, current, .. } => {
                apply_and_save(&snapshot, &current)?;
            }
            SharedFolderResyncOutcome::NotReported => eprintln!("Folder still missing from batch"),
            SharedFolderResyncOutcome::LaggedDuringResync => eprintln!("Ring filled again"),
            _ => eprintln!("Keep the saved position"),
        }
    }
    Ok(())
}
```

`NotReported` and `LaggedDuringResync` leave the reader paused at its old
position. Check `needs_resync()` before waiting again. Retry while the group
is live when the folder is reported again or the reader can keep up.
Cancellation or a failed read also leaves the reader paused. Check
`snapshot().refresh` and `group.terminal_error()` for the cause. The group publishes
its terminal error before waking pending resync calls. If the group
stops or fails before the reader accepts a successful reply, even a ready
snapshot cannot advance the position. The reader returns
`Error::EventSubscriptionFailure`. Open a new group from your saved positions.

## Observe an owned process exit

Call `ManagedInstance::control_generation` before waiting. Pass that marker and a deadline to `ManagedInstance::observe_control_exit`. If the wait returns `TimedOut`, keep the result as a record of what was known at that time. Wait again with the same marker. An `Exited` outcome contains the program's exit report, including its normal or forced exit and cleanup. A different generation is rejected before waiting.

The wait sends no shutdown or termination command. To shut down intentionally, use the owning handle's explicit lifecycle methods. A borrowed management connection can observe logical device identity. It cannot confirm an owned generation's exit.
