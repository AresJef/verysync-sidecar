//! Bounded, caller-owned event subscriptions for the fixed baseline.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::{Client, DeviceId, Error, ResponseDiagnostic, Result, BASELINE_ENGINE_VERSION};

/// A fixed native event buffer. Sequence IDs belong only to their source.
///
/// Disk changes use a separate native subscription from ordinary engine events.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum EventSource {
    /// Ordinary engine events from `GET /rest/events` with the native default mask.
    Standard,
    /// Local and remote disk changes from `GET /rest/events/disk`.
    Disk,
    /// A canonical explicit name selection on `GET /rest/events`.
    Filtered(EventFilter),
    /// Native Local-API index-event buffer; optional canonical filter. Cursors
    /// are never interchangeable with GUI-key standard/disk/filtered sources.
    LocalIndex(Option<EventFilter>),
}

/// A bounded, canonical selection of native event names.
///
/// Names are sorted and deduplicated, so input order does not change a cursor's
/// source. Unknown names remain explicit; validation does not prove that the
/// fixed native engine recognizes them. Ordinary Debug excludes all names.
#[derive(Clone, Eq, PartialEq)]
pub struct EventFilter {
    names: String,
}
impl EventFilter {
    /// Select 1..=64 event kinds, each name at most 128 UTF-8 bytes.
    ///
    /// Empty names, commas, controls and whitespace are rejected. Unknown names
    /// can be supplied through [`EventKind::Unknown`] without losing spelling.
    ///
    /// ```
    /// use verysync_sidecar::{sync::EventFilter, sync::EventKind};
    /// let filter = EventFilter::new([
    ///     EventKind::StateChanged,
    ///     EventKind::ConfigurationSaved,
    ///     EventKind::StateChanged,
    /// ])?;
    /// assert_eq!(filter.names().collect::<Vec<_>>(), ["ConfigSaved", "StateChanged"]);
    /// # Ok::<(), verysync_sidecar::Error>(())
    /// ```
    pub fn new(kinds: impl IntoIterator<Item = EventKind>) -> Result<Self> {
        Self::from_names(kinds.into_iter().map(|kind| match kind {
            EventKind::ConfigurationSaved => "ConfigSaved".to_owned(),
            EventKind::FolderPaused => "FolderPaused".to_owned(),
            EventKind::FolderResumed => "FolderResumed".to_owned(),
            EventKind::StateChanged => "StateChanged".to_owned(),
            EventKind::LocalChangeDetected => "LocalChangeDetected".to_owned(),
            EventKind::RemoteChangeDetected => "RemoteChangeDetected".to_owned(),
            EventKind::Unknown(name) => name,
        }))
    }
    fn from_names(names: impl IntoIterator<Item = String>) -> Result<Self> {
        let mut selected = BTreeSet::new();
        for (index, name) in names.into_iter().enumerate() {
            if index >= 64
                || name.is_empty()
                || name.len() > 128
                || name
                    .chars()
                    .any(|c| c == ',' || c.is_control() || c.is_whitespace())
            {
                return Err(invalid_options());
            }
            selected.insert(name);
        }
        if selected.is_empty() {
            return Err(invalid_options());
        }
        Ok(Self {
            names: selected.into_iter().collect::<Vec<_>>().join(","),
        })
    }
    /// Inspect the selected names in canonical order; these can be sensitive.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.names.split(',')
    }
    pub(crate) fn query_value(&self) -> &str {
        &self.names
    }
}
impl fmt::Debug for EventFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventFilter")
            .field("name_count", &self.names().count())
            .finish()
    }
}
impl Serialize for EventFilter {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.names.serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for EventFilter {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let names = String::deserialize(deserializer)?;
        Self::from_names(names.split(',').map(str::to_owned)).map_err(serde::de::Error::custom)
    }
}

/// A consumed position in the upstream event sequence, bound to engine identity.
///
/// The start time is the upstream string, not a durable generation identifier.
/// Resuming always reports that continuity needs reconciliation; it cannot prove
/// no unobserved restart occurred between subscriptions.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct EventCursor {
    /// Native buffer whose sequence IDs this cursor describes.
    pub source: EventSource,
    /// Selected engine device identity.
    pub device_id: DeviceId,
    /// Reported engine start time, when available.
    pub engine_started_at: Option<String>,
    /// Last consumed sequence ID; zero means before the first event.
    pub last_id: u64,
}
impl fmt::Debug for EventCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventCursor")
            .field("source", &self.source)
            .field("device_id", &self.device_id)
            .field("generation_reported", &self.engine_started_at.is_some())
            .field("last_id", &self.last_id)
            .finish()
    }
}

/// Event names whose presence has been observed in the fixed engine baseline.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum EventKind {
    /// The engine saved its configuration. Payloads can contain credentials.
    ConfigurationSaved,
    /// One folder was paused.
    FolderPaused,
    /// One folder resumed.
    FolderResumed,
    /// One folder's activity state changed.
    StateChanged,
    /// The native engine detected a local filesystem change.
    LocalChangeDetected,
    /// The native engine applied a change received from a peer.
    RemoteChangeDetected,
    /// Another upstream name, retained without discarding its payload.
    Unknown(String),
}
impl fmt::Debug for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ConfigurationSaved => "ConfigurationSaved",
            Self::FolderPaused => "FolderPaused",
            Self::FolderResumed => "FolderResumed",
            Self::StateChanged => "StateChanged",
            Self::LocalChangeDetected => "LocalChangeDetected",
            Self::RemoteChangeDetected => "RemoteChangeDetected",
            Self::Unknown(_) => "Unknown(..)",
        })
    }
}

/// One bounded upstream event. Ordinary Debug excludes all payload/extra values.
#[derive(Clone)]
pub struct EngineEvent {
    /// Position after consuming this event.
    pub cursor: EventCursor,
    /// Upstream global ID, if supplied; not interchangeable with the sequence ID.
    pub global_id: Option<u64>,
    /// Upstream timestamp string, without clock normalization.
    pub time: String,
    /// Known name or an explicitly unknown name.
    pub kind: EventKind,
    data: serde_json::Value,
    extra: BTreeMap<String, serde_json::Value>,
}

impl EngineEvent {
    /// Explicitly inspect the upstream payload, which may contain credentials.
    pub fn data(&self) -> &serde_json::Value {
        &self.data
    }
    /// Inspect unmodeled envelope fields, without silently dropping them.
    pub fn extra(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.extra
    }
}
impl fmt::Debug for EngineEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineEvent")
            .field("cursor", &self.cursor)
            .field("kind", &self.kind)
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// Why state must be queried again before treating event-derived data as complete.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EventGapReason {
    /// A new subscription resumed a cursor without a durable server generation token.
    ResumedContinuityUnverified,
    /// The reported engine start time changed.
    EngineStartTimeChanged,
    /// The newest sequence ID moved behind the consumed position.
    CursorReset,
    /// The next available event skipped one or more sequence IDs.
    MissingEvents,
    /// A transport failure or deadline interrupted observation.
    ConnectionInterrupted,
    /// A previously advertised batch was no longer available.
    BatchUnavailable,
    /// Status reads before and after the event snapshot disagreed on generation.
    ObservationChanged,
    /// One shared reader fell behind its bounded ring and must resynchronize.
    SubscriberLagged,
}

impl fmt::Display for EventGapReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ResumedContinuityUnverified =>
                "Some updates may be missing between the saved position and this subscription. Read the current state.",
            Self::EngineStartTimeChanged =>
                "VerySync reported a different start time. Read the current state before using further updates.",
            Self::CursorReset =>
                "The saved event position is ahead of the position VerySync now reports. Read the current state.",
            Self::MissingEvents =>
                "Some updates were skipped in the event stream. Read the current state before relying on later updates.",
            Self::ConnectionInterrupted =>
                "The connection stopped providing updates. Check the current state of the operation you were watching.",
            Self::BatchUnavailable =>
                "A previously available batch of updates could not be retrieved. Read the current state.",
            Self::SubscriberLagged =>
                "This reader missed buffered updates. Resynchronize it before reading more events.",
            Self::ObservationChanged =>
                "VerySync's reported start time changed while reading updates. Read the current state again.",
        })
    }
}

/// Explicit loss/uncertainty notification; callers must refresh relevant state.
#[derive(Clone, Debug)]
pub struct EventGap {
    /// The observed reason, without claiming a complete history of server failures.
    pub reason: EventGapReason,
    /// Position before this gap.
    pub previous: EventCursor,
    /// Position used after consuming this notification.
    pub resume_from: EventCursor,
}

/// An ordered event, gap notification or successful bounded reconnection.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum EventStreamItem {
    /// An actual upstream event.
    Event(EngineEvent),
    /// Continuity is incomplete or cannot be established; refresh state explicitly.
    Gap(EventGap),
    /// Reads recovered after this many total reconnect attempts in this subscription.
    Reconnected {
        /// Total attempts consumed; the budget is never reset by success.
        attempts_used: u16,
    },
}

/// Resource and recovery policy for one explicitly started event subscription.
#[derive(Clone, Debug)]
pub struct EventOptions {
    source: EventSource,
    cursor: Option<EventCursor>,
    queue_capacity: usize,
    batch_limit: usize,
    poll_interval: Duration,
    reconnect_attempts: u16,
    reconnect_delay: Duration,
}
impl Default for EventOptions {
    fn default() -> Self {
        Self {
            source: EventSource::Standard,
            cursor: None,
            queue_capacity: 32,
            batch_limit: 256,
            poll_interval: Duration::from_secs(1),
            reconnect_attempts: 3,
            reconnect_delay: Duration::from_secs(1),
        }
    }
}
impl EventOptions {
    /// Choose the management event buffer. Local index buffers require a Local API connection.
    pub fn source(mut self, source: EventSource) -> Result<Self> {
        if matches!(source, EventSource::LocalIndex(_)) {
            return Err(invalid_options());
        }
        self.source = source;
        Ok(self)
    }
    /// Resume this cursor. Identity is checked before subscription network reads.
    pub fn resume_from(mut self, cursor: EventCursor) -> Result<Self> {
        validate_cursor(&cursor)?;
        self.cursor = Some(cursor);
        Ok(self)
    }
    pub(crate) fn is_standard(&self) -> bool {
        self.source == EventSource::Standard
    }
    pub(crate) fn has_resume_cursor(&self) -> bool {
        self.cursor.is_some()
    }
    /// Bound queued items to 1..=1024 (default 32); a full queue applies backpressure.
    pub fn queue_capacity(mut self, capacity: usize) -> Result<Self> {
        if !(1..=1024).contains(&capacity) {
            return Err(invalid_options());
        }
        self.queue_capacity = capacity;
        Ok(self)
    }
    /// Ask for at most 1..=256 events per buffered upstream response (default 256).
    /// The engine returns the newest tail, so small batches can produce explicit gaps.
    pub fn batch_limit(mut self, limit: usize) -> Result<Self> {
        if !(1..=256).contains(&limit) {
            return Err(invalid_options());
        }
        self.batch_limit = limit;
        Ok(self)
    }
    /// Set snapshot polling to 10ms..=60s (default 1s), independently of request deadlines.
    pub fn poll_interval(mut self, interval: Duration) -> Result<Self> {
        if interval < Duration::from_millis(10) || interval > Duration::from_secs(60) {
            return Err(invalid_options());
        }
        self.poll_interval = interval;
        Ok(self)
    }
    /// Set the lifetime reconnect budget, 0..=64. Zero disables automatic recovery.
    pub fn reconnect_attempts(mut self, attempts: u16) -> Result<Self> {
        if attempts > 64 {
            return Err(invalid_options());
        }
        self.reconnect_attempts = attempts;
        Ok(self)
    }
    /// Set fixed recovery delay to 10ms..=60s (default 1s); no mutation is retried.
    pub fn reconnect_delay(mut self, delay: Duration) -> Result<Self> {
        if delay < Duration::from_millis(10) || delay > Duration::from_secs(60) {
            return Err(invalid_options());
        }
        self.reconnect_delay = delay;
        Ok(self)
    }
}
pub(crate) fn validate_cursor(cursor: &EventCursor) -> Result<()> {
    if cursor.last_id >= i64::MAX as u64
        || cursor
            .engine_started_at
            .as_ref()
            .is_some_and(|value| !crate::client::valid_generation(value))
    {
        return Err(invalid_options());
    }
    Ok(())
}

fn invalid_options() -> Error {
    Error::InvalidConfiguration {
        reason: "event option is outside its documented bound",
    }
}

/// A bounded subscription whose task belongs to this value, never to the engine.
///
/// Dropping aborts its pending read/backpressure wait. [`Self::close`] also awaits
/// task cancellation. Neither action stops an engine. Cancelling [`Self::next`]
/// alone leaves the subscription active and does not consume a queued item.
pub struct EventSubscription {
    receiver: mpsc::Receiver<Result<EventStreamItem>>,
    task: Option<JoinHandle<()>>,
    cursor: EventCursor,
}
impl EventSubscription {
    /// Receive the next item or terminal error; `None` means the task has ended.
    pub async fn next(&mut self) -> Option<Result<EventStreamItem>> {
        let item = self.receiver.recv().await?;
        match &item {
            Ok(EventStreamItem::Event(event)) => self.cursor = event.cursor.clone(),
            Ok(EventStreamItem::Gap(gap)) => self.cursor = gap.resume_from.clone(),
            _ => (),
        }
        Some(item)
    }
    /// Position of the last consumed item, never a producer's unconsumed queue tail.
    pub fn cursor(&self) -> &EventCursor {
        &self.cursor
    }
    /// Current number of queued items, bounded by the selected capacity.
    pub fn buffered_items(&self) -> usize {
        self.receiver.len()
    }
    /// Cancel and await this subscription's task without sending an engine command.
    pub async fn close(mut self) -> Result<()> {
        self.receiver.close();
        if let Some(task) = self.task.take() {
            task.abort();
            match task.await {
                Ok(()) => (),
                Err(error) if error.is_cancelled() => (),
                Err(_) => return Err(Error::EventSubscriptionFailure),
            }
        }
        Ok(())
    }
}
impl Drop for EventSubscription {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}
impl fmt::Debug for EventSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventSubscription")
            .field("cursor", &self.cursor)
            .field("buffered_items", &self.buffered_items())
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
pub(crate) struct WireEvent {
    id: u64,
    #[serde(rename = "globalID")]
    global_id: Option<u64>,
    time: String,
    #[serde(rename = "type")]
    name: String,
    #[serde(default)]
    data: serde_json::Value,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}
impl WireEvent {
    pub(crate) fn into_event(self, mut cursor: EventCursor) -> EngineEvent {
        cursor.last_id = self.id;
        let kind = match self.name.as_str() {
            "ConfigSaved" => EventKind::ConfigurationSaved,
            "FolderPaused" => EventKind::FolderPaused,
            "FolderResumed" => EventKind::FolderResumed,
            "StateChanged" => EventKind::StateChanged,
            "LocalChangeDetected" => EventKind::LocalChangeDetected,
            "RemoteChangeDetected" => EventKind::RemoteChangeDetected,
            _ => EventKind::Unknown(self.name),
        };
        EngineEvent {
            cursor,
            global_id: self.global_id,
            time: self.time,
            kind,
            data: self.data,
            extra: self.extra,
        }
    }
}

pub(crate) fn validate_wire(events: &[WireEvent], limit: usize) -> bool {
    events.len() <= limit
        && events
            .iter()
            .all(|e| e.id > 0 && e.id < i64::MAX as u64 && !e.name.is_empty() && !e.time.is_empty())
        && events.windows(2).all(|pair| pair[0].id < pair[1].id)
}

async fn head(client: &EventConnection, source: &EventSource) -> Result<EventCursor> {
    let status = client.system_status().await?;
    let latest = client.event_wire(source, 0, 1).await?;
    let after = client.system_status().await?;
    if status.start_time != after.start_time
        || status
            .start_time
            .as_deref()
            .is_some_and(|value| !crate::client::valid_generation(value))
    {
        return Err(Error::EventGenerationChanged);
    }
    Ok(EventCursor {
        source: source.clone(),
        device_id: status.device_id,
        engine_started_at: status.start_time,
        last_id: latest.last().map_or(0, |e| e.id),
    })
}

impl Client {
    /// Start an explicitly owned bounded event subscription for the fixed baseline.
    ///
    /// Establishes an authenticated current cursor before returning. With no
    /// resume cursor, earlier history is deliberately excluded. No background
    /// task is started if initial validation/reads fail. Polls use a newest-event
    /// snapshot before requesting a known available tail; this avoids the fixed
    /// engine's broken response observed for a cursor ahead of its current ID.
    ///
    /// Select disk or filtered buffers with [EventOptions::source]. A new
    /// empty buffer may interrupt the initial response on v2.33.2. No initial
    /// read is retried. Cursors must match the selected source.
    pub async fn subscribe_events(&self, options: EventOptions) -> Result<EventSubscription> {
        self.subscribe_event_source(options.source.clone(), options)
            .await
    }

    async fn subscribe_event_source(
        &self,
        source: EventSource,
        options: EventOptions,
    ) -> Result<EventSubscription> {
        let (subscription, _) =
            subscribe(EventConnection::Management(self.clone()), source, options).await?;
        Ok(subscription)
    }

    pub(crate) async fn subscribe_events_with_head(
        &self,
        options: EventOptions,
    ) -> Result<(EventSubscription, EventCursor)> {
        subscribe(
            EventConnection::Management(self.clone()),
            EventSource::Standard,
            options,
        )
        .await
    }
}

impl crate::LocalApiClient {
    /// Observe the native licensed Local-API index buffer using the same bounded
    /// queue, source-bound cursor, explicit gap notifications and finite read
    /// recovery as management streams. Initial failures start no task and are
    /// not retried. This registers a native in-memory event subscription only;
    /// it never enables licensing, manufactures an event or changes files.
    pub async fn subscribe_index_events(&self, options: EventOptions) -> Result<EventSubscription> {
        let (subscription, _) = subscribe(
            EventConnection::LocalApi(self.clone()),
            EventSource::LocalIndex(None),
            options,
        )
        .await?;
        Ok(subscription)
    }
    /// Observe one explicit canonical name filter on the Local-API index source.
    /// Filtered/default and GUI-key cursors remain distinct. Unknown names are
    /// sent explicitly, without claiming native recognition or reliable history.
    pub async fn subscribe_filtered_index_events(
        &self,
        filter: EventFilter,
        options: EventOptions,
    ) -> Result<EventSubscription> {
        let (subscription, _) = subscribe(
            EventConnection::LocalApi(self.clone()),
            EventSource::LocalIndex(Some(filter)),
            options,
        )
        .await?;
        Ok(subscription)
    }
}

#[derive(Clone)]
enum EventConnection {
    Management(Client),
    LocalApi(crate::LocalApiClient),
}
impl EventConnection {
    fn instance(&self) -> &crate::InstanceInfo {
        match self {
            Self::Management(client) => client.instance(),
            Self::LocalApi(client) => client.instance(),
        }
    }
    async fn version(&self) -> Result<crate::EngineVersion> {
        match self {
            Self::Management(client) => client.version().await,
            Self::LocalApi(client) => client.version().await,
        }
    }
    async fn system_status(&self) -> Result<crate::SystemStatus> {
        match self {
            Self::Management(client) => client.system_status().await,
            Self::LocalApi(client) => client.system_status().await,
        }
    }
    async fn event_wire(
        &self,
        source: &EventSource,
        since: u64,
        limit: usize,
    ) -> Result<Vec<WireEvent>> {
        match self {
            Self::Management(client) => client.event_wire(source, since, limit).await,
            Self::LocalApi(client) => client.index_event_wire(source, since, limit).await,
        }
    }
}
fn require_runtime() -> Result<()> {
    tokio::runtime::Handle::try_current().map_err(|_| Error::InvalidConfiguration {
        reason: "event subscriptions require a Tokio runtime with I/O and timers",
    })?;
    Ok(())
}

async fn subscribe(
    client: EventConnection,
    source: EventSource,
    options: EventOptions,
) -> Result<(EventSubscription, EventCursor)> {
    require_runtime()?;
    if let Some(cursor) = &options.cursor {
        if cursor.source != source {
            return Err(Error::InvalidConfiguration {
                reason: "event cursor belongs to another native event source",
            });
        }
        if cursor.device_id != client.instance().device_id {
            return Err(Error::IdentityMismatch {
                expected: cursor.device_id.clone(),
                actual: client.instance().device_id.clone(),
            });
        }
    }
    verify_version(&client).await?;
    let latest = head(&client, &source).await?;
    let cursor = options.cursor.clone().unwrap_or_else(|| latest.clone());
    let subscription = start_subscription(client, options, cursor, latest.clone());
    Ok((subscription, latest))
}

fn start_subscription(
    client: EventConnection,
    options: EventOptions,
    cursor: EventCursor,
    latest: EventCursor,
) -> EventSubscription {
    let (sender, receiver) = mpsc::channel(options.queue_capacity);
    let task = tokio::spawn(run(client, options, cursor.clone(), latest, sender));
    EventSubscription {
        receiver,
        task: Some(task),
        cursor,
    }
}

/// The subscription cursor is the final handoff, which can be newer than the head.
pub(crate) struct SharedStartup {
    pub(crate) head: EventCursor,
    pub(crate) tail: Vec<std::sync::Arc<EventStreamItem>>,
    pub(crate) subscription: EventSubscription,
}

impl Client {
    pub(crate) async fn shared_startup(
        &self,
        options: EventOptions,
        resumes: &[&EventCursor],
    ) -> Result<SharedStartup> {
        require_runtime()?;
        let client = EventConnection::Management(self.clone());
        verify_version(&client).await?;
        let head = head(&client, &EventSource::Standard).await?;
        let oldest = resumes
            .iter()
            .copied()
            .filter(|p| p.engine_started_at == head.engine_started_at && p.last_id < head.last_id)
            .min_by_key(|p| p.last_id);
        let mut handoff = head.clone();
        let mut tail = Vec::new();
        if let Some(cursor) = oldest {
            let events = verified_tail(&client, cursor, options.batch_limit).await?;
            if events.last().is_some_and(|last| last.id < head.last_id) {
                return Err(invalid_batch());
            }
            for wire in events {
                handoff.last_id = wire.id;
                tail.push(std::sync::Arc::new(EventStreamItem::Event(
                    wire.into_event(handoff.clone()),
                )));
            }
        }
        let subscription = start_subscription(client, options, handoff.clone(), handoff);
        Ok(SharedStartup {
            head,
            tail,
            subscription,
        })
    }
}

async fn verify_version(client: &EventConnection) -> Result<()> {
    if client.version().await?.version != BASELINE_ENGINE_VERSION {
        return Err(Error::IncompatibleVersion {
            actual: "event engine is outside the fixed baseline".to_owned(),
        });
    }
    Ok(())
}
async fn send(sender: &mpsc::Sender<Result<EventStreamItem>>, item: EventStreamItem) -> bool {
    sender.send(Ok(item)).await.is_ok()
}
async fn gap(
    sender: &mpsc::Sender<Result<EventStreamItem>>,
    reason: EventGapReason,
    previous: &EventCursor,
    resume_from: &EventCursor,
) -> bool {
    send(
        sender,
        EventStreamItem::Gap(EventGap {
            reason,
            previous: previous.clone(),
            resume_from: resume_from.clone(),
        }),
    )
    .await
}
async fn verified_tail(
    client: &EventConnection,
    cursor: &EventCursor,
    limit: usize,
) -> Result<Vec<WireEvent>> {
    let events = client
        .event_wire(&cursor.source, cursor.last_id, limit)
        .await?;
    if client.system_status().await?.start_time != cursor.engine_started_at {
        return Err(Error::EventGenerationChanged);
    }
    if events
        .first()
        .is_some_and(|first| first.id <= cursor.last_id)
    {
        return Err(invalid_batch());
    }
    Ok(events)
}

pub(crate) fn missing_before(cursor: &EventCursor, id: u64) -> Option<EventCursor> {
    (id > cursor.last_id.saturating_add(1)).then(|| EventCursor {
        last_id: id - 1,
        ..cursor.clone()
    })
}

async fn batch(
    client: &EventConnection,
    options: &EventOptions,
    cursor: &mut EventCursor,
    latest: EventCursor,
    sender: &mpsc::Sender<Result<EventStreamItem>>,
) -> Result<bool> {
    let reason = if latest.engine_started_at != cursor.engine_started_at {
        Some(EventGapReason::EngineStartTimeChanged)
    } else if latest.last_id < cursor.last_id {
        Some(EventGapReason::CursorReset)
    } else {
        None
    };
    if let Some(reason) = reason {
        verify_version(client).await?;
        if !gap(sender, reason, cursor, &latest).await {
            return Ok(false);
        }
        *cursor = latest;
    } else if latest.last_id > cursor.last_id {
        let events = verified_tail(client, cursor, options.batch_limit).await?;
        if !events.is_empty() {
            for wire in events {
                if let Some(resume) = missing_before(cursor, wire.id) {
                    if !gap(sender, EventGapReason::MissingEvents, cursor, &resume).await {
                        return Ok(false);
                    }
                }
                let event = wire.into_event(cursor.clone());
                let next = event.cursor.clone();
                if !send(sender, EventStreamItem::Event(event)).await {
                    return Ok(false);
                }
                *cursor = next;
            }
        } else {
            if !gap(sender, EventGapReason::BatchUnavailable, cursor, &latest).await {
                return Ok(false);
            }
            *cursor = latest;
        }
    }
    Ok(true)
}
fn invalid_batch() -> Error {
    Error::InvalidResponse {
        operation: "read ordered engine events",
        response: ResponseDiagnostic::new(200, Vec::new()),
    }
}
async fn run(
    client: EventConnection,
    options: EventOptions,
    mut cursor: EventCursor,
    initial: EventCursor,
    sender: mpsc::Sender<Result<EventStreamItem>>,
) {
    if options.cursor.is_some()
        && !gap(
            &sender,
            EventGapReason::ResumedContinuityUnverified,
            &cursor,
            &cursor,
        )
        .await
    {
        return;
    }
    let mut snapshot = Some(initial);
    let mut attempts = 0;
    let mut recovering = false;
    loop {
        let observation = async {
            if recovering {
                verify_version(&client).await?;
            }
            let latest = match snapshot.take() {
                Some(latest) => latest,
                None => head(&client, &cursor.source).await?,
            };
            if recovering
                && !send(
                    &sender,
                    EventStreamItem::Reconnected {
                        attempts_used: attempts,
                    },
                )
                .await
            {
                return Ok(false);
            }
            batch(&client, &options, &mut cursor, latest, &sender).await
        };
        let result =
            tokio::select! { _ = sender.closed() => return, result = observation => result };
        match result {
            Ok(false) => return,
            Ok(true) => recovering = false,
            Err(error) => {
                let retryable = matches!(
                    error,
                    Error::Transport { .. } | Error::Timeout { .. } | Error::EventGenerationChanged
                );
                let reason = if matches!(error, Error::EventGenerationChanged) {
                    EventGapReason::ObservationChanged
                } else {
                    EventGapReason::ConnectionInterrupted
                };
                if retryable && !gap(&sender, reason, &cursor, &cursor).await {
                    return;
                }
                if !retryable || attempts >= options.reconnect_attempts {
                    let _ = sender.send(Err(error)).await;
                    return;
                }
                attempts += 1;
                recovering = true;
            }
        }
        tokio::select! {
            _ = sender.closed() => return,
            _ = tokio::time::sleep(if recovering { options.reconnect_delay } else { options.poll_interval }) => (),
        }
    }
}
