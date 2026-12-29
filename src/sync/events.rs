//! Bounded, caller-owned event subscriptions for the fixed baseline.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use crate::internal::limits;
use serde::{Deserialize, Serialize};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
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
#[non_exhaustive]
pub struct EventFilter {
    names: String,
}
impl EventFilter {
    /// Select 1..=64 event kinds, each name at most 128 UTF-8 bytes.
    ///
    /// Empty names, commas, controls and whitespace are rejected. Unknown names
    /// can be supplied through [`EventKind::Unknown`] without losing spelling.
    ///
    /// Duplicate kinds collapse. This prints `ConfigSaved, StateChanged`.
    ///
    /// ```rust
    /// use verysync_sidecar::{Result, sync::{EventFilter, EventKind}};
    ///
    /// fn main() -> Result<()> {
    ///     let filter = EventFilter::from_set([
    ///         EventKind::StateChanged,
    ///         EventKind::ConfigurationSaved,
    ///         EventKind::StateChanged,
    ///     ])?;
    ///     println!("{}", filter.names().collect::<Vec<_>>().join(", "));
    ///     Ok(())
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the set is empty, a name is malformed or different kinds share a
    /// wire name. Returns `LimitExceeded` when input exceeds its size budget.
    pub fn from_set(kinds: impl IntoIterator<Item = EventKind>) -> Result<Self> {
        let mut selected = BTreeMap::new();
        for (index, kind) in kinds.into_iter().enumerate() {
            if index >= 64 {
                return Err(Error::LimitExceeded {
                    resource: crate::LimitResource::InputItems,
                    limit: 64,
                    context: crate::error::context!(
                        "EventFilter::from_set",
                        Validate,
                        Some("kinds")
                    ),
                });
            }
            let name = match &kind {
                EventKind::ConfigurationSaved => "ConfigSaved".to_owned(),
                EventKind::FolderPaused => "FolderPaused".to_owned(),
                EventKind::FolderResumed => "FolderResumed".to_owned(),
                EventKind::StateChanged => "StateChanged".to_owned(),
                EventKind::LocalChangeDetected => "LocalChangeDetected".to_owned(),
                EventKind::RemoteChangeDetected => "RemoteChangeDetected".to_owned(),
                EventKind::Unknown(name) => {
                    if name.len() > 128 {
                        return Err(Error::LimitExceeded {
                            resource: crate::LimitResource::InputBytes,
                            limit: 128,
                            context: crate::error::context!(
                                "EventFilter::from_set",
                                Validate,
                                Some("kinds")
                            )
                            .detail(None, Some(index)),
                        });
                    }
                    if name.is_empty()
                        || name
                            .chars()
                            .any(|c| c == ',' || c.is_control() || c.is_whitespace())
                    {
                        return Err(invalid_options(
                            crate::error::context!(
                                "EventFilter::from_set",
                                Validate,
                                Some("kinds")
                            )
                            .detail(None, Some(index)),
                        ));
                    }
                    name.clone()
                }
            };
            if selected
                .get(&name)
                .is_some_and(|previous| previous != &kind)
            {
                return Err(Error::InvalidInput {
                    reason: "different event kinds use the same wire name",
                    issue: crate::InputIssue::Incompatible,
                    context: crate::error::context!(
                        "EventFilter::from_set",
                        Validate,
                        Some("kinds")
                    ),
                });
            }
            selected.insert(name, kind);
        }
        if selected.is_empty() {
            return Err(invalid_options(crate::error::context!(
                "EventFilter::from_set",
                Validate,
                Some("kinds")
            )));
        }
        Ok(Self {
            names: selected.into_keys().collect::<Vec<_>>().join(","),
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
crate::internal::redact::private_debug!(EventFilter);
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
        Self::from_set(
            names
                .split(',')
                .map(|name| EventKind::Unknown(name.to_owned())),
        )
        .map_err(serde::de::Error::custom)
    }
}

/// A consumed position in the upstream event sequence, bound to engine identity.
///
/// The start time is the upstream string, not a durable generation identifier.
/// Resuming always reports that continuity needs reconciliation; it cannot prove
/// no unobserved restart occurred between subscriptions.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EventCursor {
    /// Native buffer whose sequence IDs this cursor describes.
    source: EventSource,
    /// Selected engine device identity.
    device_id: DeviceId,
    /// Reported engine start time, when available.
    engine_started_at: Option<String>,
    /// Last consumed sequence ID; zero means before the first event.
    last_id: u64,
}
impl EventCursor {
    /// Restore a position for the original source and device. Supply the saved
    /// engine start time as `Some(value)` or `None` if it was unavailable.
    /// Without it the cursor alone cannot establish continuity across restarts.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the sequence cannot advance or the engine start time is blank or
    /// contains controls. Returns `LimitExceeded` when input exceeds its size budget.
    pub fn new(
        source: EventSource,
        device_id: DeviceId,
        engine_started_at: Option<String>,
        last_id: u64,
    ) -> Result<Self> {
        let cursor = Self {
            source,
            device_id,
            engine_started_at,
            last_id,
        };
        validate_cursor(&cursor)?;
        Ok(cursor)
    }
    /// Native sequence source.
    pub fn source(&self) -> &EventSource {
        &self.source
    }
    /// Selected device identity.
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }
    /// Reported start time, if available.
    pub fn engine_started_at(&self) -> Option<&str> {
        self.engine_started_at.as_deref()
    }
    /// Last consumed sequence ID.
    pub fn last_id(&self) -> u64 {
        self.last_id
    }
}
crate::internal::redact::private_debug!(EventCursor);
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
    frame_bytes: usize,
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
pub(crate) struct EventOptions {
    source: EventSource,
    cursor: Option<EventCursor>,
    queue_capacity: usize,
    max_queue_bytes: usize,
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
            max_queue_bytes: limits::DEFAULT_EVENT_BYTE_BUDGET,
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
            return Err(invalid_options(crate::error::context!(
                "ManagementEventSource::new",
                Validate,
                Some("source")
            )));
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
    fn with_cursor(self, cursor: Option<EventCursor>) -> Result<Self> {
        match cursor {
            Some(cursor) => self.resume_from(cursor),
            None => Ok(self),
        }
    }
    pub(crate) fn has_resume_cursor(&self) -> bool {
        self.cursor.is_some()
    }
    /// Bound queued items to 1..=1024 (default 32); a full queue applies backpressure.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` outside 1 through 1,024 items.
    pub fn queue_capacity(mut self, capacity: usize) -> Result<Self> {
        if !(1..=1024).contains(&capacity) {
            return Err(invalid_options(crate::error::context!(
                "EventStreamPolicy::queue_capacity",
                Validate,
                Some("capacity")
            )));
        }
        self.queue_capacity = capacity;
        Ok(self)
    }
    pub(crate) fn max_queue_bytes(mut self, bytes: usize) -> Result<Self> {
        if !(limits::MIN_EVENT_BYTE_BUDGET..=limits::MAX_EVENT_BYTE_BUDGET).contains(&bytes) {
            return Err(invalid_options(crate::error::context!(
                "EventStreamPolicy::budget",
                Validate,
                Some("budget")
            )));
        }
        self.max_queue_bytes = bytes;
        Ok(self)
    }
    /// Ask for at most 1..=256 events per buffered upstream response (default 256).
    /// The engine returns the newest tail, so small batches can produce explicit gaps.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` outside 1 through 256 events.
    pub fn batch_limit(mut self, limit: usize) -> Result<Self> {
        if !(1..=256).contains(&limit) {
            return Err(invalid_options(crate::error::context!(
                "EventStreamPolicy::batch_limit",
                Validate,
                Some("limit")
            )));
        }
        self.batch_limit = limit;
        Ok(self)
    }
    /// Set snapshot polling to 10ms..=60s (default 1s), independently of request deadlines.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` outside 10 ms through 60 s.
    pub fn poll_interval(mut self, interval: Duration) -> Result<Self> {
        if interval < Duration::from_millis(10) || interval > Duration::from_secs(60) {
            return Err(invalid_options(crate::error::context!(
                "EventStreamPolicy::poll_interval",
                Validate,
                Some("interval")
            )));
        }
        self.poll_interval = interval;
        Ok(self)
    }
    /// Set the lifetime reconnect budget, 0..=64. Zero disables automatic recovery.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` outside 0 through 64 attempts.
    pub fn reconnect_attempts(mut self, attempts: u16) -> Result<Self> {
        if attempts > 64 {
            return Err(invalid_options(crate::error::context!(
                "EventStreamPolicy::reconnect_attempts",
                Validate,
                Some("attempts")
            )));
        }
        self.reconnect_attempts = attempts;
        Ok(self)
    }
    /// Set fixed recovery delay to 10ms..=60s (default 1s); no mutation is retried.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` outside 10 ms through 60 s.
    pub fn reconnect_delay(mut self, delay: Duration) -> Result<Self> {
        if delay < Duration::from_millis(10) || delay > Duration::from_secs(60) {
            return Err(invalid_options(crate::error::context!(
                "EventStreamPolicy::reconnect_delay",
                Validate,
                Some("delay")
            )));
        }
        self.reconnect_delay = delay;
        Ok(self)
    }
}
pub(crate) fn validate_event_generation(
    value: Option<&str>,
    context: crate::ErrorContext,
) -> Result<()> {
    let Some(value) = value else { return Ok(()) };
    if value.len() > 256 {
        return Err(Error::LimitExceeded {
            resource: crate::LimitResource::InputBytes,
            limit: 256,
            context,
        });
    }
    if !crate::client::valid_generation(value) || value.chars().any(char::is_control) {
        return Err(Error::invalid_input(
            "event start time must be nonblank and control-free",
            context,
        ));
    }
    Ok(())
}

pub(crate) fn validate_cursor(cursor: &EventCursor) -> Result<()> {
    if cursor.last_id >= i64::MAX as u64 {
        return Err(invalid_options(crate::error::context!(
            "EventCursor::new",
            Validate,
            Some("last_id")
        )));
    }
    validate_event_generation(
        cursor.engine_started_at.as_deref(),
        crate::error::context!("EventCursor::new", Validate, Some("engine_started_at")),
    )
}

fn invalid_options(context: crate::ErrorContext) -> Error {
    Error::InvalidInput {
        reason: "event option is outside its documented bound",
        issue: crate::InputIssue::Format,
        context,
    }
}

/// A bounded subscription whose task belongs to this value, never to the engine.
///
/// Dropping aborts its pending read/backpressure wait. [`Self::close`] also awaits
/// task cancellation. Neither action stops an engine. Cancelling [`Self::next`]
/// alone leaves the subscription active and does not consume a queued item.
pub struct EventSubscription {
    receiver: mpsc::Receiver<Queued>,
    queued_bytes: Arc<AtomicUsize>,
    task: Option<JoinHandle<()>>,
    cursor: EventCursor,
}
impl EventSubscription {
    /// Receive the next item or terminal error. `None` means the task has ended.
    /// Dropping a pending wait lets you poll again. A timeout delivered as
    /// `Some(Err(error))` ends the stream. Resume from the last processed cursor
    /// and refresh current state before relying on new events.
    ///
    /// # Errors
    ///
    /// The stream yields an error for a failed poll that cannot be recovered or `LimitExceeded`
    /// for an oversized event buffer. Inspect gap items separately from terminal failures.
    pub async fn next(&mut self) -> Option<Result<EventStreamItem>> {
        let (item, charge) = self.receiver.recv().await?;
        self.queued_bytes
            .fetch_sub(charge.num_permits(), Ordering::Relaxed);
        drop(charge);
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
    /// Count native frames, synthetic notices and retained diagnostic payloads.
    pub fn buffered_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Relaxed)
    }
    /// Cancel and await this subscription's task without sending an engine command.
    ///
    /// # Errors
    ///
    /// Returns `TaskFailed` if the background task cannot be joined normally. Closing the reader
    /// does not stop the engine.
    pub async fn close(mut self) -> Result<()> {
        self.receiver.close();
        if let Some(task) = self.task.take() {
            task.abort();
            match task.await {
                Ok(()) => (),
                Err(error) if error.is_cancelled() => (),
                Err(source) => {
                    return Err(Error::TaskFailed {
                        source: Some(crate::OpaqueError::new(
                            source,
                            crate::ErrorCategory::LocalSystem,
                        )),
                        context: crate::error::context!("EventSubscription::close", Dispatch),
                    })
                }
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
            .field("buffered_bytes", &self.buffered_bytes())
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
pub(crate) struct WireEvent {
    #[serde(skip)]
    frame_bytes: usize,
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
            frame_bytes: self.frame_bytes,
            data: self.data,
            extra: self.extra,
        }
    }
}

// Use serde_json for value boundaries, including nested objects and escaped
// strings. The scanner only consumes delimiters between complete JSON values.
pub(crate) fn skip_space(input: &[u8]) -> &[u8] {
    let count = input
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    &input[count..]
}

pub(crate) fn json_value(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let input = skip_space(input);
    let mut values =
        serde_json::Deserializer::from_slice(input).into_iter::<serde::de::IgnoredAny>();
    values.next()?.ok()?;
    Some(input.split_at(values.byte_offset()))
}

pub(crate) fn event_frames(body: &[u8], limit: usize, max_bytes: usize) -> Result<Vec<&[u8]>> {
    fn rest_done(rest: &[u8]) -> bool {
        skip_space(rest)
            .strip_prefix(b"]")
            .is_some_and(|end| skip_space(end).is_empty())
    }
    let mut rest = skip_space(body)
        .strip_prefix(b"[")
        .ok_or_else(invalid_batch)?;
    let mut frames = Vec::new();
    let mut remaining = max_bytes;
    if rest_done(rest) {
        return Ok(frames);
    }
    loop {
        if frames.len() == limit {
            return Err(invalid_batch());
        }
        rest = skip_space(rest);
        // Never let a deeply nested rejected frame grow the scanner's scratch
        // storage beyond the remaining budget.
        let bounded = &rest[..rest.len().min(remaining)];
        let (frame, _) = json_value(bounded).ok_or_else(|| {
            if rest.len() > remaining {
                event_limit(max_bytes)
            } else {
                invalid_batch()
            }
        })?;
        let suffix = &rest[frame.len()..];
        remaining -= frame.len();
        frames.push(frame);
        rest = skip_space(suffix);
        if rest_done(rest) {
            return Ok(frames);
        }
        rest = rest.strip_prefix(b",").ok_or_else(invalid_batch)?;
    }
}

pub(crate) fn decode_wire(
    operation: &'static str,
    status: u16,
    body: Vec<u8>,
    limit: usize,
    max_bytes: usize,
) -> Result<Vec<WireEvent>> {
    let decode = || {
        let frames = event_frames(&body, limit, max_bytes)?;
        let mut events = Vec::with_capacity(frames.len());
        let mut previous = 0;
        for frame in frames {
            let mut event: WireEvent =
                serde_json::from_slice(frame).map_err(|_| invalid_batch())?;
            if event.id <= previous
                || event.id >= i64::MAX as u64
                || event.name.is_empty()
                || event.time.is_empty()
            {
                return Err(invalid_batch());
            }
            previous = event.id;
            event.frame_bytes = frame.len();
            events.push(event);
        }
        Ok(events)
    };
    decode().map_err(|error| match error {
        Error::InvalidResponse { .. } => Error::InvalidResponse {
            operation,
            response: Some(ResponseDiagnostic::new(status, body)),
            issue: crate::ResponseIssue::Decode,
            source: None,
            context: crate::error::context!("EventSubscription::close", Receive),
        },
        other => other,
    })
}

async fn head(
    client: &EventConnection,
    source: &EventSource,
    max_bytes: usize,
) -> Result<EventCursor> {
    let status = client.system_status().await?;
    let latest = client.event_wire(source, 0, 1, max_bytes).await?;
    let after = client.system_status().await?;
    if status.start_time != after.start_time
        || validate_event_generation(
            status.start_time.as_deref(),
            crate::error::context!("SyncClient::subscribe_events", Receive),
        )
        .is_err()
    {
        return Err(Error::StateChanged {
            kind: crate::ChangeKind::Generation,
            context: crate::error::context!("EventSubscription::close", Observe),
        });
    }
    Ok(EventCursor {
        source: source.clone(),
        device_id: status.device_id,
        engine_started_at: status.start_time,
        last_id: latest.last().map_or(0, |e| e.id),
    })
}

impl crate::SyncClient<'_> {
    /// Open a bounded management stream. A saved position must match the source
    /// and device. Without one, observation starts at the current head.
    ///
    /// # Errors
    ///
    /// Returns `IdentityMismatch` for a cursor from another device or propagates initial read
    /// failures. The `EventByteBudget` bounds buffering. Inspect subsequent items for gaps and
    /// stream errors.
    pub async fn subscribe_events(
        self,
        source: crate::ManagementEventSource,
        policy: crate::EventStreamPolicy,
    ) -> Result<EventSubscription> {
        crate::error::at_entry!("SyncClient::subscribe_events", async move {
            let options = source.options(policy)?;
            let (subscription, _) = subscribe(
                EventConnection::Management(self.0.clone()),
                options.source.clone(),
                options,
            )
            .await?;
            Ok(subscription)
        })
        .await
    }
}
impl Client {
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
    /// Pass `None` for new index events or `Some(cursor)` to resume the same index.
    /// Observe the native licensed Local-API index buffer using the same bounded
    /// queue, source-bound cursor, explicit gap notifications and finite read
    /// recovery as management streams. Initial failures start no task and are
    /// not retried. This registers a native in-memory event subscription only;
    /// it never enables licensing, manufactures an event or changes files.
    ///
    /// # Errors
    ///
    /// Returns `IdentityMismatch` for a cursor from another device or propagates initial read
    /// failures. The `EventByteBudget` bounds buffering. Inspect subsequent items for gaps and
    /// stream errors.
    pub async fn subscribe_index_events(
        &self,
        policy: crate::EventStreamPolicy,
        cursor: Option<EventCursor>,
    ) -> Result<EventSubscription> {
        crate::error::at_entry!("LocalApiClient::subscribe_index_events", async move {
            let (subscription, _) = subscribe(
                EventConnection::LocalApi(self.clone()),
                EventSource::LocalIndex(None),
                policy.into_options().with_cursor(cursor)?,
            )
            .await?;
            Ok(subscription)
        })
        .await
    }
    /// Observe one explicit canonical name filter on the Local-API index source.
    /// Pass `None` to start at the current head or `Some(cursor)` to resume
    /// the same filter. Default and GUI-key cursors remain distinct. Unknown names are
    /// sent explicitly, without claiming native recognition or reliable history.
    ///
    /// # Errors
    ///
    /// Returns `IdentityMismatch` for a cursor from another device or propagates initial read
    /// failures. The `EventByteBudget` bounds buffering. Inspect subsequent items for gaps and
    /// stream errors.
    pub async fn subscribe_filtered_index_events(
        &self,
        filter: EventFilter,
        policy: crate::EventStreamPolicy,
        cursor: Option<EventCursor>,
    ) -> Result<EventSubscription> {
        crate::error::at_entry!(
            "LocalApiClient::subscribe_filtered_index_events",
            async move {
                let (subscription, _) = subscribe(
                    EventConnection::LocalApi(self.clone()),
                    EventSource::LocalIndex(Some(filter)),
                    policy.into_options().with_cursor(cursor)?,
                )
                .await?;
                Ok(subscription)
            }
        )
        .await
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
        max_bytes: usize,
    ) -> Result<Vec<WireEvent>> {
        match self {
            Self::Management(client) => client.event_wire(source, since, limit, max_bytes).await,
            Self::LocalApi(client) => {
                client
                    .index_event_wire(source, since, limit, max_bytes)
                    .await
            }
        }
    }
}
fn require_runtime() -> Result<()> {
    crate::error::require_runtime(crate::error::context!(
        "LocalApiClient::subscribe_filtered_index_events",
        Preflight
    ))?;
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
            return Err(Error::InvalidInput {
                reason: "event cursor belongs to another native event source",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "LocalApiClient::subscribe_filtered_index_events",
                    Validate
                ),
            });
        }
        if cursor.device_id != client.instance().device_id {
            return Err(Error::IdentityMismatch {
                expected: cursor.device_id.clone(),
                actual: client.instance().device_id.clone(),
                context: crate::error::context!(
                    "LocalApiClient::subscribe_filtered_index_events",
                    Verify
                ),
            });
        }
    }
    verify_version(&client).await?;
    let latest = head(&client, &source, options.max_queue_bytes).await?;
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
    let (sender, mut subscription) = event_queue(&options, cursor.clone());
    let entry = match client {
        EventConnection::Management(_) => {
            &const { crate::ErrorLocation::new("SyncClient::subscribe_events", None) }
        }
        EventConnection::LocalApi(_) => {
            &const { crate::ErrorLocation::new("LocalApiClient::subscribe_index_events", None) }
        }
    };
    subscription.task = Some(tokio::spawn(crate::error::request_scope(
        entry,
        run(client, options, cursor, latest, sender),
    )));
    subscription
}

fn event_queue(options: &EventOptions, cursor: EventCursor) -> (EventSender, EventSubscription) {
    let (tx, receiver) = mpsc::channel(options.queue_capacity);
    let max_bytes = options.max_queue_bytes;
    let budget = Arc::new(Semaphore::new(max_bytes));
    let queued_bytes = Arc::new(AtomicUsize::new(0));
    let sender = EventSender {
        tx,
        budget,
        max_bytes,
        queued_bytes: queued_bytes.clone(),
    };
    let subscription = EventSubscription {
        receiver,
        queued_bytes,
        task: None,
        cursor,
    };
    (sender, subscription)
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
        let head = head(&client, &EventSource::Standard, options.max_queue_bytes).await?;
        let oldest = resumes
            .iter()
            .copied()
            .filter(|p| p.engine_started_at == head.engine_started_at && p.last_id < head.last_id)
            .min_by_key(|p| p.last_id);
        let mut handoff = head.clone();
        let mut tail = Vec::new();
        if let Some(cursor) = oldest {
            let events = verified_tail(
                &client,
                cursor,
                options.batch_limit,
                options.max_queue_bytes,
            )
            .await?;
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
    let version = client.version().await?.version;
    if version != BASELINE_ENGINE_VERSION {
        let actual = match client {
            EventConnection::Management(client) => client.event_version_diagnostic(&version),
            EventConnection::LocalApi(client) => client.event_version_diagnostic(&version),
        };
        return Err(Error::IncompatibleVersion {
            actual,
            context: crate::error::context!(
                "LocalApiClient::subscribe_filtered_index_events",
                Verify
            ),
        });
    }
    Ok(())
}
impl EventStreamItem {
    pub(crate) fn buffered_bytes(&self) -> usize {
        fn cursor_bytes(cursor: &EventCursor) -> usize {
            let filter = match &cursor.source {
                EventSource::Filtered(filter) | EventSource::LocalIndex(Some(filter)) => {
                    filter.names.len()
                }
                _ => 0,
            };
            filter
                + cursor.device_id.as_str().len()
                + cursor.engine_started_at.as_ref().map_or(0, String::len)
                + size_of::<u64>()
        }
        match self {
            Self::Event(event) => event.frame_bytes,
            Self::Gap(gap) => cursor_bytes(&gap.previous) + cursor_bytes(&gap.resume_from),
            Self::Reconnected { .. } => size_of::<u16>(),
        }
    }
}

fn event_limit(limit: usize) -> Error {
    Error::LimitExceeded {
        limit,
        resource: crate::LimitResource::EventBytes,
        context: crate::error::context!("SyncClient::subscribe_events", Receive),
    }
}

// Count owned protocol bytes, excluding static labels and transport internals.
// Never present a shortened response as the original diagnostic.
pub(crate) fn bounded_event_error(error: Error, limit: usize) -> (Error, usize) {
    let mut cause = &error;
    while let Error::TlsCertificateRejected { source, .. }
    | Error::MutationOutcomeUnknown { source, .. } = cause
    {
        cause = source;
    }
    let bytes = match cause {
        Error::AccessDenied { response, .. }
        | Error::Api { response, .. }
        | Error::Http { response, .. }
        | Error::InvalidResponse {
            response: Some(response),
            ..
        }
        | Error::LicenseRequired { response, .. }
        | Error::OfficialAccountRejected { response, .. }
        | Error::ShareKeyRejected { response, .. }
        | Error::UpgradeReleaseUnavailable { response, .. } => response.body_bytes().len(),
        Error::IncompatibleVersion { actual, .. } => actual.as_str().map_or(0, str::len),
        Error::IdentityMismatch {
            expected, actual, ..
        } => expected.as_str().len() + actual.as_str().len(),
        _ => 0,
    };
    if bytes > limit {
        (event_limit(limit), 0)
    } else {
        (error, bytes)
    }
}

type Queued = (Result<EventStreamItem>, OwnedSemaphorePermit);
struct EventSender {
    tx: mpsc::Sender<Queued>,
    queued_bytes: Arc<AtomicUsize>,
    budget: Arc<Semaphore>,
    max_bytes: usize,
}
impl EventSender {
    async fn enqueue(&self, item: Result<EventStreamItem>) -> bool {
        // Release oversized evidence before waiting for a queue slot.
        let (item, bytes) = match item {
            Ok(item) => {
                let bytes = item.buffered_bytes();
                if bytes > self.max_bytes {
                    (Err(event_limit(self.max_bytes)), 0)
                } else {
                    (Ok(item), bytes)
                }
            }
            Err(error) => {
                let (error, bytes) = bounded_event_error(error, self.max_bytes);
                (Err(error), bytes)
            }
        };
        let keep_reading = item.is_ok();
        let Ok(slot) = self.tx.reserve().await else {
            return false;
        };
        let Ok(charge) = self.budget.clone().acquire_many_owned(bytes as u32).await else {
            return false;
        };
        self.queued_bytes.fetch_add(bytes, Ordering::Relaxed);
        slot.send((item, charge));
        keep_reading
    }
}
async fn send(sender: &EventSender, item: EventStreamItem) -> bool {
    sender.enqueue(Ok(item)).await
}
async fn gap(
    sender: &EventSender,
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
    max_bytes: usize,
) -> Result<Vec<WireEvent>> {
    let events = client
        .event_wire(&cursor.source, cursor.last_id, limit, max_bytes)
        .await?;
    if client.system_status().await?.start_time != cursor.engine_started_at {
        return Err(Error::StateChanged {
            kind: crate::ChangeKind::Generation,
            context: crate::error::context!(
                "LocalApiClient::subscribe_filtered_index_events",
                Observe
            ),
        });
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
    sender: &EventSender,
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
        let events =
            verified_tail(client, cursor, options.batch_limit, options.max_queue_bytes).await?;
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
        response: None,
        issue: crate::ResponseIssue::Decode,
        source: None,
        context: crate::error::context!("LocalApiClient::subscribe_filtered_index_events", Receive),
    }
}
async fn run(
    client: EventConnection,
    options: EventOptions,
    mut cursor: EventCursor,
    initial: EventCursor,
    sender: EventSender,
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
            // Do not start a new network poll while either queue bound is full.
            if sender.tx.reserve().await.is_err() || sender.budget.acquire().await.is_err() {
                return Ok(false);
            }
            if recovering {
                verify_version(&client).await?;
            }
            let latest = match snapshot.take() {
                Some(latest) => latest,
                None => head(&client, &cursor.source, options.max_queue_bytes).await?,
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
            tokio::select! { _ = sender.tx.closed() => return, result = observation => result };
        match result {
            Ok(false) => return,
            Ok(true) => recovering = false,
            Err(error) => {
                let retryable = matches!(
                    error,
                    Error::Transport { .. }
                        | Error::Timeout { .. }
                        | Error::StateChanged {
                            kind: crate::ChangeKind::Generation,
                            ..
                        }
                );
                let reason = if matches!(
                    error,
                    Error::StateChanged {
                        kind: crate::ChangeKind::Generation,
                        ..
                    }
                ) {
                    EventGapReason::ObservationChanged
                } else {
                    EventGapReason::ConnectionInterrupted
                };
                if retryable && !gap(&sender, reason, &cursor, &cursor).await {
                    return;
                }
                if !retryable || attempts >= options.reconnect_attempts {
                    let _ = sender.enqueue(Err(error)).await;
                    return;
                }
                attempts += 1;
                recovering = true;
            }
        }
        tokio::select! {
            _ = sender.tx.closed() => return,
            _ = tokio::time::sleep(if recovering { options.reconnect_delay } else { options.poll_interval }) => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_rejects_a_late_oversize_frame_before_decoding_any_wire_event() {
        // The first object is syntactically valid but lacks every required field.
        // A typed-first decoder would report InvalidResponse instead.
        let max = limits::MIN_EVENT_BYTE_BUDGET;
        let oversized = format!(r#"{{"data":"{}"}}"#, "x".repeat(max));
        for body in [format!("[{oversized}]"), format!("[{{}}, {oversized}]")] {
            let Err(error) = decode_wire("test", 200, body.into_bytes(), 2, max) else {
                panic!("oversized event was accepted");
            };
            assert_eq!(error.stage(), crate::ErrorStage::Receive);
            assert!(
                matches!(error, Error::LimitExceeded { resource: crate::LimitResource::EventBytes, limit, .. } if limit == max)
            );
        }
        let frame = br#"{"id":1,"time":"now","type":"new","data":{"nested":["],\"",{}]}}"#;
        let body = [b" [ ".as_slice(), frame, b" ] "].concat();
        assert_eq!(
            event_frames(&body, 1, frame.len()).unwrap(),
            [frame.as_slice()]
        );
        assert!(matches!(
            event_frames(&body, 1, frame.len() - 1),
            Err(Error::LimitExceeded { .. })
        ));
        assert!(matches!(
            event_frames(b"[{},{}]", 2, 3),
            Err(Error::LimitExceeded { .. })
        ));
        for body in ["[{},{}]", "[{},]", "[{}]null", "[null null]", "[\u{000b}]"] {
            assert!(event_frames(body.as_bytes(), 1, max).is_err());
        }
    }

    #[tokio::test]
    async fn management_and_index_queues_release_only_consumed_frame_bytes() {
        use std::future::Future;
        let max = limits::MIN_EVENT_BYTE_BUDGET;
        assert!(EventOptions::default().max_queue_bytes(max - 1).is_err());
        assert!(EventOptions::default()
            .max_queue_bytes(limits::MAX_EVENT_BYTE_BUDGET + 1)
            .is_err());
        let options = EventOptions::default().max_queue_bytes(max).unwrap();
        for source in [EventSource::Standard, EventSource::LocalIndex(None)] {
            let cursor = EventCursor {
                source,
                device_id: DeviceId::parse(
                    "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA",
                )
                .unwrap(),
                engine_started_at: None,
                last_id: 0,
            };
            let (sender, mut stream) = event_queue(&options, cursor.clone());
            let frame = format!(
                r#"{{"id":1,"time":"now","type":"new","data":"{}"}}"#,
                "x".repeat(max - 128)
            );
            let event = decode_wire("test", 200, format!("[{frame}]").into_bytes(), 1, max)
                .unwrap()
                .pop()
                .unwrap()
                .into_event(cursor);
            let item = EventStreamItem::Event(event);
            assert!(send(&sender, item.clone()).await);
            let mut waiting = Box::pin(send(&sender, item));
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(waiting.as_mut().poll(&mut context).is_pending());
            assert_eq!(
                (stream.buffered_items(), stream.buffered_bytes()),
                (1, frame.len())
            );
            stream.next().await.unwrap().unwrap();
            assert_eq!(stream.buffered_bytes(), 0);
            assert!(waiting.await);
            assert_eq!(stream.buffered_bytes(), frame.len());
            let error = Error::AccessDenied {
                response: ResponseDiagnostic::new(403, vec![0; max]),
                context: crate::error::context!(
                    "LocalApiClient::subscribe_filtered_index_events",
                    Receive
                ),
            };
            let mut terminal = Box::pin(sender.enqueue(Err(error)));
            assert!(terminal.as_mut().poll(&mut context).is_pending());
            assert_eq!(stream.buffered_bytes(), frame.len());
            stream.next().await.unwrap().unwrap();
            assert!(!terminal.await);
            drop(sender);
            assert_eq!(
                stream.buffered_bytes(),
                limits::MAX_RESPONSE_DIAGNOSTIC_BYTES
            );
            assert!(
                matches!(stream.next().await, Some(Err(Error::AccessDenied { response, .. })) if response.body_bytes().len() == limits::MAX_RESPONSE_DIAGNOSTIC_BYTES && response.original_len()==Some(max as u64) && response.is_truncated())
            );
            assert_eq!((stream.buffered_items(), stream.buffered_bytes()), (0, 0));
            assert!(stream.next().await.is_none());
        }
    }
}

#[cfg(test)]
mod subscription_regressions {
    use super::*;
    use crate::local_api::{LocalApiClient, LocalApiConnectOptions};
    use crate::sync::{LocalSyncEventOptions, LocalSyncEventStreamItem};
    use crate::{ApiKey, ConnectOptions, ManagementEndpoint};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const VERSION: &str = r#"{"version":"v2.33.2","os":"linux","arch":"amd64"}"#;
    const STATUS: &str =
        r#"{"myID":"AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA"}"#;
    const LARGE: usize = 5 * 1024 * 1024;

    // Each script starts with the connection handshake. Use raw bytes so
    // malformed extension values reach the real HTTP and subscription paths.
    async fn serve(replies: Vec<Vec<u8>>) -> (ManagementEndpoint, JoinHandle<()>) {
        serve_version(VERSION.to_owned(), replies).await
    }
    async fn serve_version(
        version: String,
        replies: Vec<Vec<u8>>,
    ) -> (ManagementEndpoint, JoinHandle<()>) {
        let listener = crate::internal::test_net::bind_loopback_excluding_default_async()
            .await
            .unwrap();
        let endpoint =
            ManagementEndpoint::http(&format!("http://{}/", listener.local_addr().unwrap()))
                .unwrap();
        let task = tokio::spawn(async move {
            for body in [version.into_bytes(), STATUS.into()]
                .into_iter()
                .chain(replies)
            {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    assert!(request.len() < 8192);
                    request.push(socket.read_u8().await.unwrap());
                }
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                socket.write_all(header.as_bytes()).await.unwrap();
                socket.write_all(&body).await.unwrap();
            }
        });
        (endpoint, task)
    }

    fn options(endpoint: ManagementEndpoint) -> ConnectOptions {
        ConnectOptions::new(endpoint, ApiKey::new("z").unwrap())
    }

    #[tokio::test]
    async fn observation_failures_keep_the_public_entry() -> Result<()> {
        let (endpoint, server) = serve(vec![]).await;
        let client = Client::connect(options(endpoint)).await?;
        server.await.unwrap();
        let folder = crate::FolderId::parse("folder")?;
        let cursor = EventCursor::new(
            EventSource::Standard,
            client.instance().device_id.clone(),
            None,
            1,
        )?;
        let position = crate::FolderObservationPosition::new(folder.clone(), None, cursor.clone())?;
        assert_eq!(position.folder_id(), &folder);
        assert_eq!(position.cursor().last_id(), 1);
        assert_eq!(cursor.device_id(), &client.instance().device_id);
        assert_eq!(cursor.engine_started_at(), None);
        let policy = crate::EventStreamPolicy::default();
        let error = client
            .folders()
            .observe(&folder, None, policy.clone())
            .await
            .unwrap_err();
        assert_eq!(error.location().entry(), "FoldersClient::observe");
        let error = client
            .folders()
            .resume_observation(position, policy)
            .await
            .unwrap_err();
        assert_eq!(
            error.location().entry(),
            "FoldersClient::resume_observation"
        );
        let error = client
            .folders()
            .observe_many(
                [crate::FolderObservationStart::Current(folder)],
                Default::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.location().entry(), "FoldersClient::observe_many");
        Ok(())
    }

    #[tokio::test]
    async fn windows_scope_rejects_a_hidden_parent_before_reading() -> Result<()> {
        let (endpoint, server) = serve_version(VERSION.replace("linux", "windows"), vec![]).await;
        let client = LocalApiClient::connect(LocalApiConnectOptions::new(endpoint)?).await?;
        server.await.unwrap();
        let scope = crate::FolderScope::Subpath(crate::RelativeSubpath::parse(r"dir\..\outside")?);
        let error = client
            .browse_folder(&crate::FolderId::parse("folder")?, &scope)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::InvalidInput { .. }));
        assert_eq!(error.location().entry(), "LocalApiClient::browse_folder");
        Ok(())
    }

    #[tokio::test]
    async fn invalid_template_sends_no_post_before_raw_read() -> Result<()> {
        let (endpoint, server) = serve(vec![b"raw-reply".to_vec()]).await;
        let client = LocalApiClient::connect(LocalApiConnectOptions::new(endpoint)?).await?;
        let template = crate::FolderDefaults {
            label: String::new(),
            paused: true,
            rescan_interval_seconds: 60,
            watcher_enabled: false,
            extra: BTreeMap::from([("type".into(), "receive-encrypted".into())]),
        };
        let options = crate::CreateFolderOptions::new(
            crate::FolderId::parse("folder")?,
            crate::TargetPath::remote(crate::PathStyle::Unix, "/folder")?,
        );
        let error = client.create_folder(&template, &options).await.unwrap_err();
        assert!(matches!(
            error,
            Error::InvalidInput { .. } | Error::SafetyRejected { .. }
        ));
        assert_eq!(error.location().entry(), "LocalApiClient::create_folder");
        let request = crate::RawRequest::new(
            crate::RawMethod::Get,
            ["synthetic"],
            crate::RequestEffect::ReadOnly,
        )?;
        assert_eq!(client.raw_request(request).await?.body, b"raw-reply");
        server.await.unwrap();
        Ok(())
    }

    async fn wait_for_terminal(stream: &EventSubscription) {
        tokio::time::timeout(Duration::from_secs(8), async {
            while stream.buffered_items() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(stream.buffered_items(), 1);
    }

    #[tokio::test]
    async fn oversized_management_and_index_diagnostics_are_replaced_before_enqueue() {
        for index in [false, true] {
            let mut bad = b"[{}]".to_vec();
            bad.resize(LARGE, b' ');
            let (endpoint, server) = serve(vec![
                VERSION.into(),
                STATUS.into(),
                b"[]".to_vec(),
                STATUS.into(),
                STATUS.into(),
                bad,
            ])
            .await;
            let policy = crate::EventStreamPolicy::default()
                .queue_capacity(1)
                .unwrap();
            let mut stream = if index {
                let config = LocalApiConnectOptions::new(endpoint)
                    .unwrap()
                    .response_limit(crate::ResponseLimit::new(6 * 1024 * 1024).unwrap());
                LocalApiClient::connect(config)
                    .await
                    .unwrap()
                    .subscribe_index_events(policy, None)
                    .await
                    .unwrap()
            } else {
                Client::connect(
                    options(endpoint)
                        .response_limit(crate::ResponseLimit::new(6 * 1024 * 1024).unwrap()),
                )
                .await
                .unwrap()
                .sync()
                .subscribe_events(crate::ManagementEventSource::default(), policy)
                .await
                .unwrap()
            };
            wait_for_terminal(&stream).await;
            assert_eq!(
                stream.buffered_bytes(),
                limits::MAX_RESPONSE_DIAGNOSTIC_BYTES
            );
            let error = stream.next().await.unwrap().unwrap_err();
            let diagnostic = error.response().unwrap();
            assert!(diagnostic.is_truncated());
            assert_eq!(diagnostic.original_len(), Some(LARGE as u64));
            assert!(stream.next().await.is_none());
            assert_eq!(stream.cursor().last_id, 0);
            assert_eq!((stream.buffered_items(), stream.buffered_bytes()), (0, 0));
            stream.close().await.unwrap();
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn generation_change_masks_long_version_before_key_expansion() {
        let changed = STATUS.replace('}', r#","startTime":"new"}"#).into_bytes();
        let version = VERSION.replace(BASELINE_ENGINE_VERSION, &"z".repeat(500_000));
        let (endpoint, server) = serve(vec![
            VERSION.into(),
            STATUS.into(),
            b"[]".to_vec(),
            STATUS.into(),
            changed.clone(),
            b"[]".to_vec(),
            changed,
            version.into_bytes(),
        ])
        .await;
        let client = Client::connect(options(endpoint)).await.unwrap();
        let mut stream = client
            .sync()
            .subscribe_events(
                crate::ManagementEventSource::default(),
                crate::EventStreamPolicy::default(),
            )
            .await
            .unwrap();
        wait_for_terminal(&stream).await;
        let bytes = stream.buffered_bytes();
        let Some(Err(Error::IncompatibleVersion { actual, .. })) = stream.next().await else {
            panic!("expected a version mismatch");
        };
        assert_eq!(actual.state(), crate::PayloadState::Truncated);
        assert_eq!(bytes, actual.as_str().unwrap().len());
        assert_eq!(stream.buffered_bytes(), 0);
        assert!(stream.next().await.is_none());
        stream.close().await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn local_error_charge_tracks_retained_body_until_consumption_or_cancel() {
        for size in [16, LARGE] {
            for cancel in [false, true] {
                let body = format!(r#"{{"error":"{}"}}"#, "x".repeat(size)).into_bytes();
                let bytes = body.len();
                let (endpoint, server) = serve(vec![STATUS.into(), STATUS.into(), body]).await;
                let client = Client::connect(
                    options(endpoint)
                        .response_limit(crate::ResponseLimit::new(6 * 1024 * 1024).unwrap()),
                )
                .await
                .unwrap();
                let mut stream = client
                    .local_sync()
                    .subscribe_events(LocalSyncEventOptions::default())
                    .unwrap();
                assert!(
                    matches!(stream.next().await, Some(Ok(LocalSyncEventStreamItem::Gap(gap))) if gap.reason == EventGapReason::ConnectionInterrupted)
                );
                assert_eq!(stream.buffered_items(), 1);
                assert_eq!(
                    stream.buffered_bytes(),
                    bytes.min(limits::MAX_RESPONSE_DIAGNOSTIC_BYTES)
                );
                if cancel {
                    stream.cancellation_handle().cancel();
                } else if size == LARGE {
                    let error = stream.next().await.unwrap().unwrap_err();
                    let diagnostic = error.response().unwrap();
                    assert_eq!(diagnostic.original_len(), Some(bytes as u64));
                    assert!(diagnostic.is_truncated());
                } else {
                    assert!(
                        matches!(stream.next().await, Some(Err(Error::Api { response, .. })) if response.body_bytes().len() == bytes)
                    );
                }
                assert_eq!((stream.buffered_items(), stream.buffered_bytes()), (0, 0));
                assert!(stream.next().await.is_none());
                assert_eq!(stream.cursor().last_sequence(), 0);
                server.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn local_extensions_require_utf8_before_any_frame_is_committed() {
        let fields = r#""events":[{"sequence":1,"type":"x","time":"t"}],"cursor":1,"missed":false,"reset":false"#;
        let extension = concat!(r#""ext":"\u2603 \uD83D\uDE00 \" "#, "\u{96ea}", r#" !""#);
        for object in [
            format!("{{{extension},{fields}}}"),
            format!("{{{fields},{extension}}}"),
        ] {
            for valid in [false, true] {
                let mut body = object.as_bytes().to_vec();
                let mut replies = vec![STATUS.into(), STATUS.into()];
                if !valid {
                    *body.iter_mut().find(|byte| **byte == b'!').unwrap() = 0xff;
                }
                replies.push(body.clone());
                if valid {
                    replies.push(STATUS.into());
                }
                let (endpoint, server) = serve(replies).await;
                let client = Client::connect(options(endpoint)).await.unwrap();
                let mut stream = client
                    .local_sync()
                    .subscribe_events(LocalSyncEventOptions::default())
                    .unwrap();
                if valid {
                    assert!(matches!(
                        stream.next().await,
                        Some(Ok(LocalSyncEventStreamItem::Event { .. }))
                    ));
                    assert_eq!(stream.cursor().last_sequence(), 1);
                } else {
                    assert!(
                        matches!(stream.next().await, Some(Ok(LocalSyncEventStreamItem::Gap(gap))) if gap.reason == EventGapReason::BatchUnavailable)
                    );
                    assert_eq!(stream.buffered_bytes(), body.len());
                    assert!(
                        matches!(stream.next().await, Some(Err(Error::InvalidResponse { response:Some(response), .. })) if response.body_bytes() == body)
                    );
                    assert!(stream.next().await.is_none());
                    assert_eq!(stream.cursor().last_sequence(), 0);
                    assert_eq!(stream.buffered_bytes(), 0);
                }
                server.await.unwrap();
            }
        }
    }
}
