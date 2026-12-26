//! Fixed membership, one event producer and one independently polled batch read.

use super::*;
use crate::events::{self, EventGap, EventSource};
use std::{
    collections::BTreeMap,
    future::Future,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, OnceLock,
    },
};
use tokio::{
    sync::{broadcast, mpsc, oneshot, watch, Notify},
    task::JoinHandle,
    time::Instant,
};

/// One reader in input order. Duplicate folders share status reads.
#[derive(Clone)]
#[non_exhaustive]
pub enum FolderObservationStart {
    /// Start at the final live handoff, excluding startup history.
    Current(FolderId),
    /// Replay available standard events after this peer-free position.
    Resume(FolderObservationPosition),
}

impl fmt::Debug for FolderObservationStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Current(_) => "Current",
            Self::Resume(_) => "Resume",
        })
    }
}

/// Independent bounds for the upstream queue, shared event ring and status reads.
#[derive(Clone)]
pub struct FolderObservationGroupOptions {
    events: EventOptions,
    ring_capacity: usize,
    max_members: usize,
    window: Duration,
}

impl Default for FolderObservationGroupOptions {
    fn default() -> Self {
        Self::from_events(EventOptions::default())
    }
}

impl FolderObservationGroupOptions {
    /// Use a standard management policy without an embedded cursor.
    /// Its queue capacity applies only to the upstream subscription.
    pub fn from_events(events: EventOptions) -> Self {
        Self {
            events,
            ring_capacity: 1024,
            max_members: 256,
            window: Duration::from_millis(50),
        }
    }

    /// Retain 1..=4096 live items per group (default 1024).
    pub fn ring_capacity(mut self, capacity: usize) -> Result<Self> {
        if !(1..=4096).contains(&capacity) {
            return Err(invalid("shared event capacity must be between 1 and 4096"));
        }
        self.ring_capacity = capacity;
        Ok(self)
    }

    /// Allow 1..=1024 readers, counting duplicates (default 256).
    pub fn max_members(mut self, limit: usize) -> Result<Self> {
        if !(1..=1024).contains(&limit) {
            return Err(invalid("the group member limit must be between 1 and 1024"));
        }
        self.max_members = limit;
        Ok(self)
    }

    /// Coalesce triggers for 10 ms through 5 s from the first trigger (default 50 ms).
    pub fn refresh_coalesce_window(mut self, window: Duration) -> Result<Self> {
        if !(Duration::from_millis(10)..=Duration::from_secs(5)).contains(&window) {
            return Err(invalid("the refresh window must be between 10 ms and 5 s"));
        }
        self.window = window;
        Ok(self)
    }
}

fn invalid(reason: &'static str) -> Error {
    Error::InvalidConfiguration { reason }
}

impl fmt::Debug for FolderObservationGroupOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderObservationGroupOptions")
            .field("ring_capacity", &self.ring_capacity)
            .field("max_members", &self.max_members)
            .finish_non_exhaustive()
    }
}

/// Result of the latest batch attempt for a selected folder.
#[derive(Clone)]
#[non_exhaustive]
pub enum SharedFolderRefresh {
    /// The batch included this folder.
    Read,
    /// The server omitted this folder. Its current state is unknown.
    NotReported,
    /// The read failed. The cause is shared across readers.
    Failed(Arc<Error>),
}

impl fmt::Debug for SharedFolderRefresh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Read => "Read",
            Self::NotReported => "NotReported",
            Self::Failed(_) => "Failed",
        })
    }
}

/// Latest batch result, independent of a reader's event position.
#[derive(Clone)]
pub struct SharedFolderSnapshot {
    /// Last successful read, possibly stale or absent. Check the refresh result.
    pub snapshot: Option<Arc<FolderObservationSnapshot>>,
    /// Outcome of the latest attempt.
    pub refresh: SharedFolderRefresh,
}

impl fmt::Debug for SharedFolderSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedFolderSnapshot")
            .field("refresh", &self.refresh)
            .field("has_snapshot", &self.snapshot.is_some())
            .finish()
    }
}

/// Only a successful resynchronization advances the paused reader.
#[non_exhaustive]
pub enum SharedFolderResyncOutcome {
    /// The reader now follows events after the batch cutpoint.
    Resumed {
        /// Last position before resynchronization.
        previous: Box<FolderObservationPosition>,
        /// Position recorded immediately before the read.
        current: Box<FolderObservationPosition>,
        /// Fresh state associated with that cutpoint.
        snapshot: Arc<FolderObservationSnapshot>,
    },
    /// The batch omitted this folder. The reader remains paused.
    NotReported,
    /// The ring overflowed during the read. The reader remains paused.
    LaggedDuringResync,
}

impl fmt::Debug for SharedFolderResyncOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Resumed { .. } => "Resumed",
            Self::NotReported => "NotReported",
            Self::LaggedDuringResync => "LaggedDuringResync",
        })
    }
}

struct Lifetime {
    readers: AtomicUsize,
    stopping: AtomicBool,
    stop: Notify,
    terminal: OnceLock<Arc<Error>>,
}

impl Lifetime {
    fn new(readers: usize) -> Self {
        Self {
            readers: AtomicUsize::new(readers),
            stopping: AtomicBool::new(false),
            stop: Notify::new(),
            terminal: OnceLock::new(),
        }
    }

    fn request_stop(&self) {
        // Readers can adopt a queued reply before the worker polls the notification.
        self.stopping.store(true, Ordering::Release);
        self.stop.notify_one();
    }
}

/// Owns the group's read task. **Dropping this handle stops every reader**,
/// even when the returned readers are still in use. Keep it until finished.
/// Dropping the last reader also stops polling. Neither action stops VerySync.
#[must_use = "dropping the group stops all shared folder observations"]
pub struct FolderObservationGroup {
    lifetime: Arc<Lifetime>,
    task: Option<JoinHandle<Result<()>>>,
}

impl FolderObservationGroup {
    /// Cancel all reads and wait for the upstream task to exit.
    pub async fn close(mut self) -> Result<()> {
        self.lifetime.request_stop();
        self.task
            .take()
            .expect("group owns its task")
            .await
            .map_err(|_| Error::EventSubscriptionFailure)?
    }

    /// Shared terminal cause, including when a paused reader cannot poll.
    pub fn terminal_error(&self) -> Option<Arc<Error>> {
        self.lifetime.terminal.get().cloned()
    }
}

impl Drop for FolderObservationGroup {
    fn drop(&mut self) {
        self.lifetime.request_stop();
    }
}

impl fmt::Debug for FolderObservationGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderObservationGroup")
            .field("readers", &self.lifetime.readers.load(Ordering::Relaxed))
            .field("failed", &self.lifetime.terminal.get().is_some())
            .finish()
    }
}

type Item = Arc<EventStreamItem>;
type Live = broadcast::Receiver<Item>;

/// A single consumer of the entire standard event stream. Only its snapshot
/// is folder-specific. Event payloads may contain sensitive data.
pub struct SharedFolderObservation {
    lifetime: Arc<Lifetime>,
    position: FolderObservationPosition,
    replay: Replay,
    live: Live,
    capacity: usize,
    snapshots: watch::Receiver<SharedFolderSnapshot>,
    requests: mpsc::Sender<Request>,
    paused: bool,
    paused_none_delivered: bool,
    ended: bool,
}

impl fmt::Debug for SharedFolderObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedFolderObservation")
            .field("last_id", &self.position.cursor.last_id)
            .field("paused", &self.paused)
            .field("ended", &self.ended)
            .finish()
    }
}

impl Drop for SharedFolderObservation {
    fn drop(&mut self) {
        if self.lifetime.readers.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.lifetime.request_stop();
        }
    }
}

impl SharedFolderObservation {
    /// Last delivered position or the last explicitly accepted resync cutpoint.
    pub fn position(&self) -> &FolderObservationPosition {
        &self.position
    }

    /// Latest batch outcome. This can advance ahead of event delivery.
    pub fn snapshot(&self) -> SharedFolderSnapshot {
        self.snapshots.borrow().clone()
    }

    /// Whether event delivery is paused after a local ring overflow.
    pub fn needs_resync(&self) -> bool {
        self.paused
    }

    /// Receive one ordered item or the shared terminal error once.
    /// The first call after SubscriberLagged delivers any known terminal error.
    /// Once paused delivery returns None, it stays None until a successful resync.
    /// Cancellation does not advance the position.
    pub async fn next(&mut self) -> Option<std::result::Result<Arc<EventStreamItem>, Arc<Error>>> {
        if self.ended || self.paused_none_delivered {
            return None;
        }
        if self.paused {
            if let Some(error) = self.lifetime.terminal.get() {
                self.ended = true;
                return Some(Err(error.clone()));
            }
            self.paused_none_delivered = true;
            return None;
        }
        let item = if let Some(item) = self.replay.next(&self.position.cursor) {
            item
        } else {
            // Tokio rounds capacity up to a power of two. Enforce the caller's
            // exact bound even when the allocated ring is larger.
            // Check after waiting: a burst can arrive before this task wakes.
            match self.live.recv().await {
                Ok(item) if self.capacity.is_power_of_two() || self.live.len() < self.capacity => {
                    item
                }
                Err(broadcast::error::RecvError::Closed) => {
                    self.ended = true;
                    return self.lifetime.terminal.get().cloned().map(Err);
                }
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {
                    self.paused = true;
                    let cursor = &self.position.cursor;
                    return Some(Ok(gap(EventGapReason::SubscriberLagged, cursor, cursor)));
                }
            }
        };
        match item.as_ref() {
            EventStreamItem::Event(event) => self.position.cursor = event.cursor.clone(),
            EventStreamItem::Gap(gap) => self.position.cursor = gap.resume_from.clone(),
            EventStreamItem::Reconnected { .. } => {}
        }
        Some(Ok(item))
    }

    /// The outer error means only this wait elapsed. An inner error is terminal,
    /// even if the underlying group failure was itself a timeout.
    pub async fn next_within(
        &mut self,
        limit: Duration,
    ) -> Result<Option<std::result::Result<Arc<EventStreamItem>, Arc<Error>>>> {
        tokio::time::timeout(limit, self.next())
            .await
            .map_err(|_| Error::Timeout {
                operation: "wait for a shared folder event",
            })
    }

    /// Rejoin after lag using a new batch read. Cancellation leaves this reader
    /// paused. If the group stops before a successful reply is adopted, this
    /// returns [Error::EventSubscriptionFailure] without advancing the position.
    /// On a failed read inspect the snapshot's refresh or group terminal cause.
    pub async fn resync(&mut self) -> Result<SharedFolderResyncOutcome> {
        if !self.paused {
            return Err(invalid("only a lagged reader can resynchronize"));
        }
        let (reply, response) = oneshot::channel();
        self.requests
            .send(Request {
                folder: self.position.folder.clone(),
                reply,
            })
            .await
            .map_err(|_| Error::EventSubscriptionFailure)?;
        match response
            .await
            .map_err(|_| Error::EventSubscriptionFailure)??
        {
            Reply::Missing => Ok(SharedFolderResyncOutcome::NotReported),
            Reply::Lagged => Ok(SharedFolderResyncOutcome::LaggedDuringResync),
            Reply::Ready(live, snapshot) => {
                // The snapshot remains valid even if the group stopped or the
                // ring overflowed while this reply was waiting in the oneshot.
                if live.is_closed()
                    || self.requests.is_closed()
                    || self.lifetime.terminal.get().is_some()
                    || self.lifetime.stopping.load(Ordering::Acquire)
                {
                    return Err(Error::EventSubscriptionFailure);
                }
                if live.len() > self.capacity {
                    return Ok(SharedFolderResyncOutcome::LaggedDuringResync);
                }
                let previous = self.position.clone();
                self.position.cursor = snapshot.trigger_cursor.clone();
                self.live = live;
                self.paused = false;
                self.paused_none_delivered = false;
                Ok(SharedFolderResyncOutcome::Resumed {
                    previous: Box::new(previous),
                    current: Box::new(self.position.clone()),
                    snapshot,
                })
            }
        }
    }
}

fn gap(reason: EventGapReason, previous: &EventCursor, resume_from: &EventCursor) -> Item {
    Arc::new(EventStreamItem::Gap(EventGap {
        reason,
        previous: previous.clone(),
        resume_from: resume_from.clone(),
    }))
}

// Keep the bounded payloads once, generating only the gaps each reader needs.
#[derive(Default)]
struct Replay {
    notice: Option<Item>,
    transition: Option<Item>,
    tail: Arc<[Item]>,
    index: usize,
}

impl Replay {
    fn new(saved: &EventCursor, head: &EventCursor, live: &EventCursor, tail: Arc<[Item]>) -> Self {
        let mut replay = Self {
            notice: Some(gap(
                EventGapReason::ResumedContinuityUnverified,
                saved,
                saved,
            )),
            ..Self::default()
        };
        if saved.engine_started_at != head.engine_started_at {
            replay.transition = Some(gap(EventGapReason::EngineStartTimeChanged, saved, live));
        } else if saved.last_id > live.last_id {
            replay.transition = Some(gap(EventGapReason::CursorReset, saved, live));
        } else if tail.is_empty() && saved.last_id < head.last_id {
            replay.transition = Some(gap(EventGapReason::BatchUnavailable, saved, head));
        } else {
            if saved.last_id > head.last_id {
                replay.transition = Some(gap(EventGapReason::CursorReset, saved, head));
            }
            replay.tail = tail;
        }
        replay
    }

    fn next(&mut self, cursor: &EventCursor) -> Option<Item> {
        if let Some(item) = self.notice.take().or_else(|| self.transition.take()) {
            return Some(item);
        }
        while let Some(item) = self.tail.get(self.index) {
            let EventStreamItem::Event(event) = item.as_ref() else {
                unreachable!("verified event tail")
            };
            let id = event.cursor.last_id;
            if let Some(resume) = events::missing_before(cursor, id) {
                return Some(gap(EventGapReason::MissingEvents, cursor, &resume));
            }
            self.index += 1;
            if id > cursor.last_id {
                return Some(item.clone());
            }
        }
        if !self.tail.is_empty() {
            self.tail = Arc::default();
        }
        None
    }
}

fn validate_start(start: &FolderObservationStart, device: &DeviceId) -> Result<()> {
    if let FolderObservationStart::Resume(position) = start {
        let cursor = &position.cursor;
        if position.peer.is_some() || cursor.source != EventSource::Standard {
            return Err(invalid(
                "shared observations require standard positions without a peer",
            ));
        }
        events::validate_cursor(cursor)?;
        if &cursor.device_id != device {
            return Err(Error::IdentityMismatch {
                expected: cursor.device_id.clone(),
                actual: device.clone(),
            });
        }
    }
    Ok(())
}

impl crate::folders::FoldersClient<'_> {
    /// Observe fixed members in input order with one standard management stream.
    ///
    /// Keep the group alive. Duplicate folders have independent positions and
    /// share one status snapshot. Startup reads at most one bounded history tail.
    /// A snapshot's trigger cursor does not make the three reads atomic.
    pub async fn observe_many(
        self,
        starts: impl IntoIterator<Item = FolderObservationStart>,
        options: FolderObservationGroupOptions,
    ) -> Result<(FolderObservationGroup, Vec<SharedFolderObservation>)> {
        reject_unscoped_cursor(&options.events)?;
        if !options.events.is_standard() {
            return Err(invalid(
                "shared observations require standard management events",
            ));
        }
        let starts: Vec<_> = starts.into_iter().take(options.max_members + 1).collect();
        if starts.is_empty() || starts.len() > options.max_members {
            return Err(invalid(
                "the group must have at least one reader and stay within its member limit",
            ));
        }
        let mut resumes = Vec::new();
        for start in &starts {
            validate_start(start, &self.0.instance().device_id)?;
            if let FolderObservationStart::Resume(position) = start {
                resumes.push(&position.cursor);
            }
        }
        let events::SharedStartup {
            head,
            tail,
            subscription,
        } = self.0.shared_startup(options.events, &resumes).await?;
        let live = subscription.cursor();
        let mut initial = match read_batch(self.0, live).await {
            Ok(batch) => batch,
            Err(error) => {
                subscription.close().await?;
                return Err(error);
            }
        };
        let lifetime = Arc::new(Lifetime::new(starts.len()));
        let (stream, _) = broadcast::channel(options.ring_capacity);
        let (requests, inbox) = mpsc::channel(starts.len());
        let mut snapshots = BTreeMap::new();
        let mut readers = Vec::with_capacity(starts.len());
        let tail: Arc<[Item]> = tail.into();
        for start in starts {
            let (position, replay) = match start {
                FolderObservationStart::Current(folder) => (
                    FolderObservationPosition {
                        folder,
                        peer: None,
                        cursor: live.clone(),
                    },
                    Replay::default(),
                ),
                FolderObservationStart::Resume(position) => {
                    let replay = Replay::new(&position.cursor, &head, live, tail.clone());
                    (position, replay)
                }
            };
            let (_, sender) = snapshots
                .entry(position.folder.as_str().to_owned())
                .or_insert_with(|| {
                    (
                        position.folder.clone(),
                        watch::channel(initial.take(&position.folder, None)).0,
                    )
                });
            readers.push(SharedFolderObservation {
                lifetime: lifetime.clone(),
                position,
                replay,
                live: stream.subscribe(),
                capacity: options.ring_capacity,
                snapshots: sender.subscribe(),
                requests: requests.clone(),
                paused: false,
                paused_none_delivered: false,
                ended: false,
            });
        }
        let worker = Worker {
            client: self.0.clone(),
            lifetime: lifetime.clone(),
            stream,
            inbox,
            snapshots,
            window: options.window,
            capacity: options.ring_capacity,
            seq: 0,
            active: None,
            pending: Vec::new(),
        };
        let task = tokio::spawn(worker.run(subscription));
        Ok((
            FolderObservationGroup {
                lifetime,
                task: Some(task),
            },
            readers,
        ))
    }
}

struct Batch {
    rows: BTreeMap<FolderId, FolderStatus>,
    started_at: SystemTime,
    observed_at: SystemTime,
    cursor: EventCursor,
}

impl Batch {
    fn take(
        &mut self,
        folder: &FolderId,
        previous: Option<Arc<FolderObservationSnapshot>>,
    ) -> SharedFolderSnapshot {
        match self.rows.remove(folder) {
            Some(status) => SharedFolderSnapshot {
                snapshot: Some(Arc::new(FolderObservationSnapshot {
                    status,
                    peer_completion: None,
                    started_at: self.started_at,
                    observed_at: self.observed_at,
                    trigger_cursor: self.cursor.clone(),
                    engine_started_at: self.cursor.engine_started_at.clone(),
                })),
                refresh: SharedFolderRefresh::Read,
            },
            None => SharedFolderSnapshot {
                snapshot: previous,
                refresh: SharedFolderRefresh::NotReported,
            },
        }
    }
}

async fn read_batch(client: &Client, cursor: &EventCursor) -> Result<Batch> {
    let started_at = SystemTime::now();
    let before = client.system_status().await?;
    if before.start_time != cursor.engine_started_at {
        return Err(Error::EventGenerationChanged);
    }
    let rows = client.read_batch_folder_status().await?;
    let after = client.system_status().await?;
    if after.start_time != before.start_time {
        return Err(Error::EventGenerationChanged);
    }
    Ok(Batch {
        rows,
        started_at,
        observed_at: SystemTime::now(),
        cursor: cursor.clone(),
    })
}

struct Request {
    folder: FolderId,
    reply: oneshot::Sender<Result<Reply>>,
}

enum Reply {
    Ready(Live, Arc<FolderObservationSnapshot>),
    Missing,
    Lagged,
}

struct Round {
    cutpoint: u64,
    waiters: Vec<(Request, Live)>,
    read: std::pin::Pin<Box<dyn Future<Output = Result<Batch>> + Send>>,
}

impl Round {
    fn lagged(&self, sequence: u64, capacity: usize) -> bool {
        sequence.saturating_sub(self.cutpoint) > capacity as u64
    }

    fn abort(self, reason: EventGapReason) {
        // The HTTP future belongs to this round. Drop it before waking waiters.
        drop(self.read);
        for (request, _) in self.waiters {
            let error = match reason {
                EventGapReason::ConnectionInterrupted => Error::EventSubscriptionFailure,
                _ => Error::EventGenerationChanged,
            };
            let _ = request.reply.send(Err(error));
        }
    }
}

struct Worker {
    client: Client,
    lifetime: Arc<Lifetime>,
    stream: broadcast::Sender<Item>,
    inbox: mpsc::Receiver<Request>,
    snapshots: BTreeMap<String, (FolderId, watch::Sender<SharedFolderSnapshot>)>,
    window: Duration,
    capacity: usize,
    seq: u64,
    // Keep replies alive until run publishes any terminal cause.
    active: Option<Round>,
    pending: Vec<Request>,
}

impl Worker {
    fn begin(&self, cursor: EventCursor, requests: Vec<Request>) -> Round {
        let client = self.client.clone();
        Round {
            cutpoint: self.seq,
            waiters: requests
                .into_iter()
                .filter(|r| !r.reply.is_closed())
                .map(|request| (request, self.stream.subscribe()))
                .collect(),
            read: Box::pin(async move { read_batch(&client, &cursor).await }),
        }
    }

    fn finish(&mut self, result: Result<Batch>) -> Result<()> {
        if let Err(
            error @ (Error::Authentication { .. }
            | Error::AccessDenied { .. }
            | Error::IdentityMismatch { .. }),
        ) = result
        {
            return Err(error);
        }
        let round = self.active.take().expect("completed read");
        let mut batch = match result {
            Ok(batch) => batch,
            Err(error) => {
                let changed = matches!(error, Error::EventGenerationChanged);
                let cause = Arc::new(error);
                for (_, sender) in self.snapshots.values() {
                    sender.send_modify(|state| {
                        state.refresh = SharedFolderRefresh::Failed(cause.clone())
                    });
                }
                for (request, _) in round.waiters {
                    let error = if changed {
                        Error::EventGenerationChanged
                    } else {
                        Error::EventSubscriptionFailure
                    };
                    let _ = request.reply.send(Err(error));
                }
                return Ok(());
            }
        };
        for (folder, sender) in self.snapshots.values() {
            sender.send_modify(|state| *state = batch.take(folder, state.snapshot.take()));
        }
        let lagged = round.lagged(self.seq, self.capacity);
        for (request, receiver) in round.waiters {
            let state = self.snapshots[request.folder.as_str()].1.borrow();
            let reply = match (&state.refresh, &state.snapshot) {
                _ if lagged => Reply::Lagged,
                (SharedFolderRefresh::Read, Some(snapshot)) => {
                    Reply::Ready(receiver, snapshot.clone())
                }
                _ => Reply::Missing,
            };
            let _ = request.reply.send(Ok(reply));
        }
        Ok(())
    }

    async fn run(mut self, mut subscription: EventSubscription) -> Result<()> {
        if let Err(error) = self.pump(&mut subscription).await {
            let _ = self.lifetime.terminal.set(Arc::new(error));
        }
        // Close the ring and outstanding replies before awaiting upstream cleanup.
        drop(self);
        subscription.close().await
    }

    async fn pump(&mut self, subscription: &mut EventSubscription) -> Result<()> {
        let mut deadline = None;
        loop {
            tokio::select! {
                _ = self.lifetime.stop.notified() => return Ok(()),
                request = self.inbox.recv() => {
                    let Some(request) = request else { return Ok(()) };
                    self.pending.retain(|r| !r.reply.is_closed());
                    self.pending.push(request);
                    deadline.get_or_insert_with(|| Instant::now() + self.window);
                }
                _ = async { tokio::time::sleep_until(deadline.expect("scheduled refresh")).await },
                    if self.active.is_none() && deadline.is_some() => {
                    deadline = None;
                    let requests = std::mem::take(&mut self.pending);
                    self.active = Some(self.begin(subscription.cursor().clone(), requests));
                }
                result = async { self.active.as_mut().expect("in-flight read").read.as_mut().await },
                    if self.active.is_some() => {
                    self.finish(result)?;
                }
                received = subscription.next() => {
                    let item = received.ok_or(Error::EventSubscriptionFailure)??;
                    if let EventStreamItem::Gap(gap) = &item {
                        if matches!(gap.reason,
                            EventGapReason::EngineStartTimeChanged | EventGapReason::CursorReset |
                            EventGapReason::ConnectionInterrupted | EventGapReason::ObservationChanged
                        ) {
                            if let Some(round) = self.active.take() {
                                round.abort(gap.reason);
                            }
                        }
                    }
                    if triggers_refresh(&item, |id| {
                        self.snapshots.get(id).is_some_and(|(_, sender)| !sender.is_closed())
                    }) {
                        deadline.get_or_insert_with(|| Instant::now() + self.window);
                    }
                    self.seq = self.seq.saturating_add(1);
                    let _ = self.stream.send(Arc::new(item));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cursor(last_id: u64) -> EventCursor {
        EventCursor {
            source: EventSource::Standard,
            device_id: DeviceId::parse(
                "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA",
            )
            .unwrap(),
            engine_started_at: Some("generation".into()),
            last_id,
        }
    }

    fn position() -> FolderObservationPosition {
        FolderObservationPosition {
            folder: FolderId::parse("private-folder").unwrap(),
            peer: None,
            cursor: cursor(3),
        }
    }

    #[test]
    fn bounds_and_untrusted_positions() {
        let options = FolderObservationGroupOptions::default();
        assert_eq!(
            (options.max_members, options.ring_capacity, options.window),
            (256, 1024, Duration::from_millis(50))
        );
        assert!(options.clone().ring_capacity(4096).is_ok());
        assert!(options.clone().ring_capacity(4097).is_err());
        assert!(options.clone().max_members(1025).is_err());
        assert!(options
            .refresh_coalesce_window(Duration::from_millis(9))
            .is_err());
        let device = cursor(0).device_id;
        let valid = |p| validate_start(&FolderObservationStart::Resume(p), &device).is_ok();
        assert!(valid(position()));
        let mut p = position();
        p.cursor.source = EventSource::Disk;
        assert!(!valid(p));
        let mut p = position();
        p.cursor.last_id = i64::MAX as u64;
        assert!(!valid(p));
        let mut p = position();
        p.cursor.engine_started_at = Some("  ".into());
        assert!(!valid(p));
        let mut p = position();
        p.peer = Some(device.clone());
        assert!(!valid(p));
        assert_eq!(
            format!("{:?}", FolderObservationStart::Resume(position())),
            "Resume"
        );
    }

    #[test]
    fn mixed_positions_replay_to_final_handoff() {
        use EventGapReason::*;
        let tail: Arc<[Item]> = [5, 7, 8]
            .map(|id| {
                let wire: events::WireEvent = serde_json::from_value(serde_json::json!({
                    "id": id, "time": "now", "type": "StateChanged"
                }))
                .unwrap();
                Arc::new(EventStreamItem::Event(wire.into_event(cursor(id))))
            })
            .into();
        let trace = |mut saved: EventCursor, tail: Arc<[Item]>| {
            let live = cursor(if tail.is_empty() { 5 } else { 8 });
            let mut replay = Replay::new(&saved, &cursor(5), &live, tail);
            let mut steps = Vec::new();
            while let Some(item) = replay.next(&saved) {
                let reason = match item.as_ref() {
                    EventStreamItem::Gap(gap) => {
                        assert_eq!(gap.previous, saved);
                        saved = gap.resume_from.clone();
                        Some(gap.reason)
                    }
                    EventStreamItem::Event(event) => {
                        saved = event.cursor.clone();
                        None
                    }
                    _ => unreachable!(),
                };
                steps.push((reason, saved.last_id));
            }
            assert_eq!(saved, live);
            assert_eq!(steps.remove(0).0, Some(ResumedContinuityUnverified));
            steps
        };
        let suffix = [(Some(MissingEvents), 6), (None, 7), (None, 8)];
        assert_eq!(trace(cursor(5), tail.clone()), suffix);
        assert_eq!(
            trace(cursor(3), tail.clone()),
            [
                (Some(MissingEvents), 4),
                (None, 5),
                suffix[0],
                suffix[1],
                suffix[2]
            ]
        );
        for id in [6, 8] {
            assert_eq!(
                trace(cursor(id), tail.clone()),
                [(Some(CursorReset), 5), suffix[0], suffix[1], suffix[2]]
            );
        }
        assert_eq!(trace(cursor(9), tail.clone()), [(Some(CursorReset), 8)]);
        let mut old = cursor(4);
        old.engine_started_at = None;
        assert_eq!(trace(old, tail), [(Some(EngineStartTimeChanged), 8)]);
        assert_eq!(
            trace(cursor(3), Arc::default()),
            [(Some(BatchUnavailable), 5)]
        );
    }

    fn live_reader(
        stream: &broadcast::Sender<Item>,
        capacity: usize,
        requests: &mpsc::Sender<Request>,
        lifetime: &Arc<Lifetime>,
    ) -> SharedFolderObservation {
        SharedFolderObservation {
            lifetime: lifetime.clone(),
            position: position(),
            replay: Replay::default(),
            live: stream.subscribe(),
            capacity,
            snapshots: watch::channel(SharedFolderSnapshot {
                snapshot: None,
                refresh: SharedFolderRefresh::NotReported,
            })
            .1,
            requests: requests.clone(),
            paused: false,
            paused_none_delivered: false,
            ended: false,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_refill_of_exact_rings_does_not_signal_lag() {
        for capacity in [1, FolderObservationGroupOptions::default().ring_capacity] {
            let (stream, _) = broadcast::channel(capacity);
            let (requests, _inbox) = mpsc::channel(1);
            let lifetime = Arc::new(Lifetime::new(1));
            let mut reader = live_reader(&stream, capacity, &requests, &lifetime);
            let item = gap(
                EventGapReason::ConnectionInterrupted,
                &cursor(3),
                &cursor(3),
            );
            let sent = item.clone();
            let producer = tokio::spawn(async move {
                for _ in 0..4096 {
                    // Refill freed slots without ever overwriting an unread item.
                    while stream.len() == capacity {
                        tokio::task::yield_now().await;
                    }
                    stream.send(sent.clone()).unwrap();
                }
            });
            tokio::time::timeout(Duration::from_secs(5), async {
                for _ in 0..4096 {
                    let received = reader.next().await.unwrap().unwrap();
                    assert!(Arc::ptr_eq(&received, &item));
                }
                producer.await.unwrap();
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn lag_is_local_and_pause_preserves_position() {
        let (stream, _) = broadcast::channel(3);
        let (requests, mut inbox) = mpsc::channel(2);
        let lifetime = Arc::new(Lifetime::new(2));
        let reader = || live_reader(&stream, 3, &requests, &lifetime);
        let mut healthy = reader();
        let mut slow = reader();
        for id in 4..=7 {
            let item = gap(EventGapReason::MissingEvents, &cursor(id - 1), &cursor(id));
            stream.send(item.clone()).unwrap();
            assert!(Arc::ptr_eq(&healthy.next().await.unwrap().unwrap(), &item));
        }
        let item = slow.next().await.unwrap().unwrap();
        assert!(
            matches!(item.as_ref(), EventStreamItem::Gap(g) if g.reason == EventGapReason::SubscriberLagged && g.previous == cursor(3) && g.resume_from == cursor(3))
        );
        assert!(slow.needs_resync());
        assert!(slow.next().await.is_none());
        assert!(slow.next().await.is_none());
        assert_eq!(slow.position(), &position());
        assert_eq!(healthy.position().cursor.last_id, 7);
        let respond = async {
            let request = inbox.recv().await.unwrap();
            let mut batch = Batch {
                rows: BTreeMap::from([(
                    request.folder.clone(),
                    serde_json::from_str("{}").unwrap(),
                )]),
                started_at: SystemTime::now(),
                observed_at: SystemTime::now(),
                cursor: cursor(7),
            };
            let snapshot = batch.take(&request.folder, None).snapshot.unwrap();
            assert!(request
                .reply
                .send(Ok(Reply::Ready(stream.subscribe(), snapshot)))
                .is_ok());
        };
        let (outcome, ()) = tokio::join!(slow.resync(), respond);
        assert!(
            matches!(outcome.unwrap(), SharedFolderResyncOutcome::Resumed { previous, current, .. }
            if previous.cursor == cursor(3) && current.cursor == cursor(7))
        );
        assert!(!slow.needs_resync());
        assert_eq!(slow.position().cursor, cursor(7));
        assert!(matches!(
            healthy.next_within(Duration::ZERO).await,
            Err(Error::Timeout { .. })
        ));
        lifetime
            .terminal
            .set(Arc::new(Error::Timeout {
                operation: "test read",
            }))
            .unwrap();
        drop(stream);
        assert!(
            matches!(healthy.next_within(Duration::from_secs(1)).await, Ok(Some(Err(error))) if matches!(*error, Error::Timeout { .. }))
        );
        assert!(healthy.next().await.is_none());
        drop(healthy);
        drop(slow);
        assert_eq!(lifetime.readers.load(Ordering::Acquire), 0);
        tokio::time::timeout(Duration::from_secs(1), lifetime.stop.notified())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn delayed_ready_cannot_rejoin_a_stopped_group() {
        enum Shutdown {
            Requested,
            EmptyRing,
            BufferedRing,
            Inbox,
            Terminal,
        }
        for shutdown in [
            Shutdown::Requested,
            Shutdown::EmptyRing,
            Shutdown::BufferedRing,
            Shutdown::Inbox,
            Shutdown::Terminal,
        ] {
            let (stream, live) = broadcast::channel(1);
            let (requests, mut inbox) = mpsc::channel(1);
            let (updates, snapshots) = watch::channel(SharedFolderSnapshot {
                snapshot: None,
                refresh: SharedFolderRefresh::NotReported,
            });
            let lifetime = Arc::new(Lifetime::new(1));
            let mut reader = SharedFolderObservation {
                lifetime: lifetime.clone(),
                position: position(),
                replay: Replay::default(),
                live,
                capacity: 1,
                snapshots,
                requests,
                paused: true,
                paused_none_delivered: true,
                ended: false,
            };
            let mut resync = Box::pin(reader.resync());
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(resync.as_mut().poll(&mut context).is_pending());
            let request = inbox.try_recv().unwrap();
            let mut batch = Batch {
                rows: BTreeMap::from([(
                    request.folder.clone(),
                    serde_json::from_str("{}").unwrap(),
                )]),
                started_at: SystemTime::now(),
                observed_at: SystemTime::now(),
                cursor: cursor(7),
            };
            let state = batch.take(&request.folder, None);
            let snapshot = state.snapshot.clone().unwrap();
            updates.send(state).unwrap();
            assert!(request
                .reply
                .send(Ok(Reply::Ready(stream.subscribe(), snapshot.clone())))
                .is_ok());

            // Each shutdown signal must suffice even before the others become visible.
            match shutdown {
                Shutdown::Requested => lifetime.request_stop(),
                Shutdown::EmptyRing => drop(stream),
                Shutdown::BufferedRing => {
                    stream
                        .send(gap(EventGapReason::MissingEvents, &cursor(7), &cursor(8)))
                        .unwrap();
                    drop(stream);
                }
                Shutdown::Inbox => inbox.close(),
                Shutdown::Terminal => lifetime
                    .terminal
                    .set(Arc::new(Error::Authentication { status: 401 }))
                    .unwrap(),
            }
            assert!(matches!(resync.await, Err(Error::EventSubscriptionFailure)));
            assert_eq!(reader.position(), &position());
            assert!(reader.needs_resync());
            assert!(reader.next().await.is_none());
            assert!(Arc::ptr_eq(&reader.snapshot().snapshot.unwrap(), &snapshot));
            if matches!(shutdown, Shutdown::Terminal) {
                assert!(matches!(
                    lifetime.terminal.get().map(Arc::as_ref),
                    Some(Error::Authentication { status: 401 })
                ));
            }
        }
    }

    #[test]
    fn cutpoint_bound_and_abort_include_all_waiters() {
        let (stream, _) = broadcast::channel(2);
        let mut responses = Vec::new();
        let mut round = Round {
            cutpoint: 10,
            waiters: Vec::new(),
            read: Box::pin(std::future::pending()),
        };
        for _ in 0..2 {
            let (reply, response) = oneshot::channel();
            responses.push(response);
            round.waiters.push((
                Request {
                    folder: position().folder,
                    reply,
                },
                stream.subscribe(),
            ));
        }
        assert!(!round.lagged(12, 2));
        assert!(round.lagged(13, 2));
        round.abort(EventGapReason::CursorReset);
        for mut response in responses {
            assert!(matches!(
                response.try_recv(),
                Ok(Err(Error::EventGenerationChanged))
            ));
        }
    }
}
