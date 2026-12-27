# Event subscriptions

Subscribe to watch changes on the selected VerySync v2.33.2 instance. A
subscription belongs to the caller. Closing it leaves the program running.
See [desktop event handling](host-integration.md#h2-desktop-events) for a host example.

If events 2 and 4 arrive after the saved position 1, you receive event 2, a
notice that event 3 is missing, then event 4. Your position moves to 2, 3 and 4
as you receive those items. On the gap, read the current state you need before
relying on later updates. Store the position only after your application has
processed the item and any required refresh.

```rust
use verysync_sidecar::{Client, sync::EventStreamPolicy, sync::EventStreamItem, Result};

async fn observe(client: &Client) -> Result<()> {
    let options = EventStreamPolicy::default()
        .queue_capacity(32)?
        .reconnect_attempts(3)?;
    let mut subscription = client.sync().subscribe_events(
        verysync_sidecar::sync::ManagementEventSource::new(
            verysync_sidecar::sync::EventSource::Standard, None,
        )?, options,
    ).await?;
    while let Some(item) = subscription.next().await {
        match item? {
            EventStreamItem::Event(event) => {
                // Process before storing this cursor with your application state.
                let cursor = event.cursor.clone();
                // Inspect event.data() explicitly if needed; it may contain secrets.
                let _ = cursor;
            }
            EventStreamItem::Gap(gap) => {
                eprintln!("{}", gap.reason);
                // Re-query all state relevant to your application before treating
                // event-derived views as complete. This example only reads status.
                let _status = client.system_status().await?;
            }
            EventStreamItem::Reconnected { .. } => {}
            _ => {}
        }
    }
    subscription.close().await?;
    Ok(())
}
```

Choose an `EventByteBudget` for `EventBuffer::Management` and pass it to
`EventStreamPolicy::budget` to change the 4 MiB default. Shared readers use
`EventBuffer::SharedRing` with an 8 MiB default. If a reader falls behind,
`Gap(SubscriberLagged)` pauses that reader until resync. A terminal stream
error ends observation. Recheck the current snapshot before resuming.

Without a resume cursor, `subscribe_events` establishes the current position
before returning and excludes earlier history. `ManagementEventSource::new(source, Some(cursor))`
accepts a previously consumed `EventCursor`. A cursor includes the authenticated
device ID, native `EventSource`, last sequence ID and the engine's reported start
time when available. Ordinary and disk buffers have independent sequence IDs;
a cursor from one source is rejected by the other before any network reads.
It is serializable, but is not a server-side subscription or a durable checkpoint.
The subscription's `cursor()` advances only when `next()` returns an event or
gap; a producer filling its queue does not acknowledge those unconsumed items.

Known names include configuration saves, folder pause/resume and folder state
changes. Other names remain `EventKind::Unknown`, with the exact name, payload,
optional global ID and unknown envelope fields preserved. Sequence IDs and
global IDs are distinct. Payload interpretation stays explicit; a configuration
event is not proof that files have synchronized. Ordinary Debug omits payload
values, extra values, unknown names and the reported generation string. Real
configuration events can include management credentials. Avoid logging or
publishing `data()` and `extra()` indiscriminately.

## Share Standard events across folders

`FoldersClient::observe_many` uses one `EventSource::Standard` subscription
and a bounded broadcast ring. See [group setup and batch recovery](control-observation.md#watch-several-folders-on-one-connection).
Use `FolderObservationGroupOptions::default()` or pass a Standard policy
without a resume cursor to `FolderObservationGroupOptions::from_events`.
Its queue capacity controls only the upstream subscription. Set
`ring_capacity` separately for 1–4096 live items (default 1024) and
`max_members` for 1–1024 readers (default 256). Supply at least one start.

A slow reader never holds up the producer or other readers. If it falls
behind the ring, only that reader receives a gap with
`EventGapReason::SubscriberLagged`. Its position stays unchanged,
and `needs_resync()` becomes true. The first `next().await` after the gap
delivers the group's terminal error once if it is already available. Once
a paused reader returns `None`, it keeps returning `None` until an in-place
`resync().await` succeeds. Upstream gaps can affect every reader.

```rust,no_run
use std::sync::Arc;
use verysync_sidecar::{Error, folders::SharedFolderObservation, sync::EventStreamItem};

async fn wait_once(
    reader: &mut SharedFolderObservation,
    handle: impl FnOnce(&EventStreamItem),
) -> Result<(), Arc<Error>> {
    match reader.next_within(verysync_sidecar::NonZeroTimeout::from_secs(2).map_err(Arc::new)?).await {
        Ok(Some(Ok(item))) => handle(&item),
        Ok(Some(Err(cause))) => return Err(cause),
        Ok(None) if reader.needs_resync() => eprintln!("Reader paused until resync"),
        Ok(None) => eprintln!("Stream ended"),
        Err(Error::Timeout { .. }) => eprintln!("Wait elapsed"),
        Err(error) => return Err(Arc::new(error)),
    }
    Ok(())
}
```

An outer `Err(Error::Timeout { .. })` ends only this wait. You can wait again
without losing your position. An inner `Ok(Some(Err(cause)))` delivers the
group's terminal `Arc<Error>` once, even when the cause is itself a timeout.
Paused readers can inspect `group.terminal_error()` directly.

Sharing cannot extend VerySync v2.33.2's native event history or guarantee
continuity across interruptions. These offline examples check API usage.
Confirm delivery and synchronization separately on isolated engines.

## Disk changes

Call `ManagementEventSource::new` with `EventSource::Disk` and `None` for the cursor.
Pass the result after `?` to `SyncClient::subscribe_events` to read the separate fixed
`GET /rest/events/disk` buffer. It shares the bounded queue, cancellation,
generation checks, finite read recovery and explicit gap notifications described
here. Its cursors use `EventSource::Disk`; ordinary subscriptions use
`EventSource::Standard`. Persist the complete cursor, including its source.

`EventKind::LocalChangeDetected` and `RemoteChangeDetected` identify native disk
change records. Inspect `data()` explicitly for the target-native `path`,
`folder` / `folderID`, `action`, file `type`, `label`, `modifiedBy` and
`modifiedTime`. Strings and unknown fields are retained without controller-side
filesystem access, path normalization, timestamp conversion or identity
expansion. A native `modifiedBy` short identifier is not a full `DeviceId`.
These records describe native changes; a file event alone does not prove that a
whole folder, every peer or an external network has synchronized. Debug hides
paths and all payload values.

The v2.33.2 disk buffer is created lazily. When it contains no records, the first
request can interrupt its response instead of returning an empty list. The
library returns that initial transport error without starting a background task
or silently retrying. That request has registered the native subscription; the
caller can explicitly try again after an actual change occurs. The library
does not write a file, scan a folder or change configuration to seed the buffer.
An empty list, if returned, remains a valid empty observation. After successful
initial reads, the shared bounded recovery policy applies.

Without a resume cursor, a successful subscription starts after the latest
available disk record. To consume available records from the beginning, supply
an explicit disk cursor with `last_id: 0`, the authenticated device identity and
the currently reported start time; the usual resumed-continuity gap is still
reported. The buffer is finite and is not a durable audit trail. Earlier changes
that predate native subscription registration cannot be recovered through this
endpoint. No event-name filter is invented for its fixed disk mask.

## Native name selections

Use `EventFilter::from_set` and `SyncClient::subscribe_events` to select event
names on the native `GET /rest/events?events=...` endpoint:

```rust
use verysync_sidecar::{Client, sync::EventFilter, sync::EventKind, sync::EventStreamPolicy, Result};

async fn selected(client: &Client) -> Result<()> {
    let filter = EventFilter::from_set([
        EventKind::ConfigurationSaved,
        EventKind::StateChanged,
    ])?;
    let stream = client.sync().subscribe_events(
        verysync_sidecar::sync::ManagementEventSource::new(
            verysync_sidecar::sync::EventSource::Filtered(filter), None,
        )?, EventStreamPolicy::default(),
    ).await?;
    // Consume events and gaps before committing application state.
    stream.close().await
}
```

The selection accepts 1 through 64 entries, each at most 128 UTF-8 bytes. Empty
names, commas, whitespace and controls are rejected before network reads. Names
are sorted and deduplicated, so reordered or duplicate input has the same
`EventSource::Filtered(filter)` cursor identity. Names serialize as one canonical
comma-separated string; deserialization revalidates the same bounds. Debug
shows only the number of selected names; inspect `filter.names()` explicitly.
Known `EventKind` variants map to their verified native spellings. Explicit
`EventKind::Unknown(name)` values preserve other spellings, without claiming that
the fixed engine recognizes them. Native unknown-name behavior is not converted
into a supported-feature claim.

Selections are performed by the engine, without fetching and discarding a
broader stream in the SDK. A filtered cursor is rejected by ordinary, disk or
different-filter subscriptions before network reads. Resume with the same
canonical filter. The native program caches finite buffers by the resolved
event mask until its service exits. Creating selections can therefore allocate
native buffers; closing the SDK stream cancels its task and does not delete a
shared native buffer. The SDK conservatively keeps different canonical name
selections distinct even if the native program resolves them to the same mask.

New native masks begin observing after registration; their empty buffer can
produce the initial interruption described for disk events. No initial retry,
implicit mutation or reconstruction of earlier history is performed. Retained
history and continuity remain subject to the same gap and generation limits.
The default ordinary mask excludes disk changes; explicitly selected disk names
on the ordinary endpoint are still a distinct SDK source from the fixed disk
endpoint.

## Continuity and recovery

Gap notifications require the caller to refresh relevant state. They cover ID
discontinuities, a newest ID behind the cursor, changes in the reported start
time, unavailable advertised batches and observed transport interruptions.
Missing IDs in the same source, at the start of a batch or between its events,
produce a `MissingEvents` notification before the next available event. The
resume position is that next event's ID minus one. A jump in the optional
global ID alone does not produce a gap. A
resumed subscription always reports uncertain continuity before replaying
available events. The upstream start time has limited precision and is optional;
it is not a unique generation token. This API cannot prove that an unobserved
restart never occurred, and does not promise exactly-once or lossless delivery.

The fixed program can interrupt an event response when the supplied cursor is
ahead of its available sequence. The library first reads a newest-event snapshot
and reconciles that position instead of sending an ahead cursor directly. A
restart between reads can still interrupt observation; that is reported and
handled by the bounded recovery policy. A small batch limit asks the upstream
for its newest tail and can itself cause a gap. Skipped IDs are reported rather
than treating a truncated tail as complete history.

Established subscriptions retry transport failures, request deadlines and
observed generation changes across a snapshot read. Status is checked before
and after the newest-event snapshot; disagreement produces an explicit
`ObservationChanged` gap instead of tagging that snapshot with an old generation.
Fetched batches also have their reported generation checked before any event is
queued. These checks detect observed changes, not same-timestamp unseen restarts.
The default is three total attempts with a one-second fixed delay. Success does
not reset this budget. Set `reconnect_attempts(0)` to disable recovery; an
interruption gap precedes the terminal error. Authentication, permission,
identity, version, response-size and schema failures terminate without automatic
retry. Initial subscription reads return their failure without starting a task.
Reconnection performs reads only and never repeats a modifying request.

## Resource ownership

The default queue holds 32 items, the batch request is limited to 256 events and
snapshot polling occurs once per second. Capacity is configurable from 1 to
1024, the batch limit from 1 to 256, and polling/recovery delays from 10ms to
60s. The reconnect budget is at most 64. These are resource policies, not
throughput or latency guarantees. Responses retain the Client's byte limit
and request deadline. Queue bounds count items; large payloads still consume
memory up to the configured response bounds. One fetched batch can be waiting
behind the bounded queue.

Polling brackets a newest-event snapshot with authenticated status reads, then fetches an
available tail when needed. Backpressure pauses the producer instead of silently
dropping queued items; upstream history may still move past a slow consumer and
produce a later gap. No unbounded retry, queue or auxiliary process is created.

Cancelling a pending `next()` preserves the subscription without consuming an
item. `close().await` cancels and joins the task, including an in-flight HTTP
read or blocked queue send. Dropping requests cancellation without awaiting it.
Both leave the management Client and engine usable.

Native tests separately verify actual configuration/state events, unknown names,
credential-safe Debug, bounded backpressure, deliberately truncated tails,
ahead-cursor recovery, actual normal engine shutdown and same-identity restart
with reconnection and generation-gap notification. Synthetic transport tests
exercise malformed/unknown schemas, finite/disabled recovery and cancellation
observed as an actual closed HTTP connection. Evidence is recorded separately.

Native disk-event tests separately observe three actual local file changes,
bounded backpressure and four received changes during a real two-core private
transfer. They retain the original archive/restoration byte checks, normal
owned process exits and caller data. The initial empty-buffer interruption is
recorded as a native limitation, with no implicit mutation or retry. These are
functional observations, not event latency or throughput guarantees.

Native filter tests separately observe a configuration-save-only stream, a
folder-pause-only stream and a union of configuration/state changes. They verify
independent source-bound cursors, equivalent reordered/duplicate selections,
credential-safe Debug, retained caller data and normal owned exit. Successful
native effects do not imply every unknown event name is recognized.
