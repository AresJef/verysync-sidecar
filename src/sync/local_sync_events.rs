//! Pull-driven native Local Sync events, separate from P2P event sequences.
use crate::events::{bounded_event_error, event_frames, json_value, skip_space};
use crate::internal::limits;
use crate::{Client, DeviceId, Error, EventGapReason, LocalSyncJobId, ResponseDiagnostic, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    time::Duration,
};
use tokio::sync::watch;

/// Identity and last consumed position for the native Local Sync event log.
/// The reported start time is not a durable server generation identifier.
#[derive(Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LocalSyncEventCursor {
    /// Authenticated core identity; other devices cannot resume this cursor.
    device_id: DeviceId,
    /// Target-reported engine start time, when available.
    engine_started_at: Option<String>,
    /// Last consumed Local Sync sequence, distinct from P2P event IDs.
    last_sequence: u64,
}
crate::internal::redact::private_debug!(LocalSyncEventCursor);
impl LocalSyncEventCursor {
    /// Restore a Local Sync sequence on its original device. Use `Some(value)`
    /// for the saved engine start time or `None` if absent. Without a start
    /// time the sequence alone cannot establish continuity after a restart.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for blank or control-bearing generation text or `LimitExceeded`
    /// above 256 bytes.
    pub fn new(
        device_id: DeviceId,
        engine_started_at: Option<String>,
        last_sequence: u64,
    ) -> Result<Self> {
        validate_generation(engine_started_at.as_deref())?;
        Ok(Self {
            device_id,
            engine_started_at,
            last_sequence,
        })
    }
    /// Selected device identity.
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }
    /// Reported engine start time.
    pub fn engine_started_at(&self) -> Option<&str> {
        self.engine_started_at.as_deref()
    }
    /// Last consumed sequence.
    pub fn last_sequence(&self) -> u64 {
        self.last_sequence
    }
}
/// One native event; private paths and unknown payloads are omitted by Debug.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSyncEvent {
    /// Exact Local Sync sequence, including the native log's own ordering.
    pub sequence: u64,
    /// Registration identity when the event identifies one.
    #[serde(default, deserialize_with = "optional_job")]
    pub job_id: Option<LocalSyncJobId>,
    /// Exact native event category, retaining unknown future names.
    #[serde(rename = "type")]
    pub kind: String,
    /// Native timestamp text, without controller clock substitution.
    pub time: String,
    /// Native action ID when supplied. Some non-action events use zero as a
    /// placeholder, so interpret it together with the event category.
    pub action_id: Option<u64>,
    /// Private target-relative path when reported.
    pub path: Option<String>,
    /// Native progress bytes; these are not proof of durable destination bytes.
    pub bytes: Option<u64>,
    /// Native cancellation flag when reported.
    pub cancelled: Option<bool>,
    /// Other private native fields, including unknown event payloads.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for LocalSyncEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSyncEvent")
            .field("sequence", &self.sequence)
            .finish_non_exhaustive()
    }
}
/// Exact native event response; absent reset/missed flags are schema errors.
#[derive(Deserialize)]
pub struct LocalSyncEventBatch {
    /// Actual returned events, possibly a known empty list.
    pub events: Vec<LocalSyncEvent>,
    /// Native response cursor; it is not an automatically consumed position.
    pub cursor: u64,
    /// The native log reports a cursor reset.
    pub reset: bool,
    /// The native log reports missed history.
    pub missed: bool,
}
impl fmt::Debug for LocalSyncEventBatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSyncEventBatch")
            .field("events", &self.events.len())
            .field("cursor", &self.cursor)
            .field("reset", &self.reset)
            .field("missed", &self.missed)
            .finish()
    }
}
/// One explicit continuity warning. Refresh affected state before relying on it.
#[derive(Clone, Debug)]
pub struct LocalSyncEventGap {
    /// Native reset, loss or observation uncertainty.
    pub reason: EventGapReason,
    /// Previously consumed position.
    pub previous: LocalSyncEventCursor,
    /// Position after consuming this warning.
    pub resume_from: LocalSyncEventCursor,
}
/// Actual event or explicit continuity warning; acknowledgements are not events.
#[derive(Debug)]
pub enum LocalSyncEventStreamItem {
    /// One actual native event and its consumed cursor.
    Event {
        /// Actual event from this native log.
        event: LocalSyncEvent,
        /// Position after consuming that event.
        cursor: LocalSyncEventCursor,
    },
    /// Lost or unverifiable continuity; no event is synthesized.
    Gap(LocalSyncEventGap),
}
/// Bounded explicit policy for a pull-driven Local Sync subscription.
#[derive(Clone, Debug)]
pub struct LocalSyncEventOptions {
    cursor: Option<LocalSyncEventCursor>,
    max_events: usize,
    max_buffer_bytes: usize,
    wait_seconds: u8,
}
impl Default for LocalSyncEventOptions {
    fn default() -> Self {
        Self {
            cursor: None,
            max_events: 1024,
            max_buffer_bytes: limits::DEFAULT_LOCAL_SYNC_EVENT_BYTES,
            wait_seconds: 1,
        }
    }
}
impl LocalSyncEventOptions {
    /// Resume an exact Local Sync cursor. The first item warns that durable
    /// continuity cannot be established by an upstream start-time string.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid resume position or `LimitExceeded` for oversized
    /// generation text.
    pub fn resume_from(mut self, cursor: LocalSyncEventCursor) -> Result<Self> {
        validate_generation(cursor.engine_started_at.as_deref()).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!(
                    "LocalSyncEventOptions::resume_from",
                    Validate,
                    Some("cursor")
                ),
            )
        })?;
        self.cursor = Some(cursor);
        Ok(self)
    }
    /// Limit the buffered native batch to a Local Sync budget.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if this `EventByteBudget` belongs to a different buffer.
    pub fn byte_budget(mut self, budget: crate::EventByteBudget) -> Result<Self> {
        self.max_buffer_bytes =
            budget
                .bytes_for(crate::EventBuffer::LocalSync)
                .map_err(|error| {
                    crate::core::validation_at(
                        error,
                        crate::error::context!(
                            "LocalSyncEventOptions::byte_budget",
                            Validate,
                            Some("budget")
                        ),
                    )
                })?;
        Ok(self)
    }
    /// Bound one buffered batch to 1..=4096 events, default 1024. Native response
    /// byte limits still apply; oversized batches fail rather than being cut.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` outside 1 through 4,096 events.
    pub fn max_events(mut self, max: usize) -> Result<Self> {
        if !(1..=4096).contains(&max) {
            return Err(Error::InvalidInput {
                reason: "choose between 1 and 4096 Local Sync updates per batch",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!(
                    "LocalSyncEventOptions::max_events",
                    Validate,
                    Some("max")
                ),
            });
        }
        self.max_events = max;
        Ok(self)
    }
    /// Explicit native long-poll wait, 0..=55 seconds. Choose a management
    /// deadline that can contain it; the SDK does not change that deadline.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the wait falls outside the supported range.
    pub fn wait(mut self, wait: crate::LocalSyncEventWait) -> Result<Self> {
        self.wait_seconds = wait.wire().map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("LocalSyncEventOptions::wait", Validate, Some("wait")),
            )
        })?;
        Ok(self)
    }
}
fn validate_generation(value: Option<&str>) -> Result<()> {
    crate::events::validate_event_generation(
        value,
        crate::error::context!(
            "LocalSyncEventCursor::new",
            Validate,
            Some("engine_started_at")
        ),
    )
}

#[derive(Deserialize)]
struct Header {
    cursor: u64,
    reset: bool,
    missed: bool,
    #[serde(rename = "events")]
    _events: serde::de::IgnoredAny,
}

struct ScannedBatch {
    header: Header,
    frames: VecDeque<(u64, Box<[u8]>)>,
    bytes: usize,
    holes: usize,
}

// The typed header validates the whole object, including duplicate fields.
// Walk the outer keys separately to borrow the exact native array bytes.
fn event_array(body: &[u8]) -> Option<&[u8]> {
    let mut rest = skip_space(body).strip_prefix(b"{")?;
    loop {
        let (key, suffix) = json_value(rest)?;
        let key: String = serde_json::from_slice(key).ok()?;
        let (value, suffix) = json_value(skip_space(suffix).strip_prefix(b":")?)?;
        if key == "events" {
            return Some(value);
        }
        rest = skip_space(suffix).strip_prefix(b",")?;
    }
}

fn read_header(
    status: u16,
    body: Vec<u8>,
    options: &LocalSyncEventOptions,
) -> Result<(Header, Vec<u8>)> {
    const OPERATION: &str = "read native Local Sync events";
    #[derive(Deserialize)]
    struct ErrorEnvelope {
        error: Option<String>,
    }
    if body.len() > options.max_buffer_bytes {
        return Err(Error::LimitExceeded {
            limit: options.max_buffer_bytes,
            resource: crate::LimitResource::EventBytes,
            context: crate::error::context!("LocalSyncEventSubscription::next", Receive),
        });
    }
    // IgnoredAny can skip invalid UTF-8 in extension values. Validate the
    // entire bounded object before trusting any cursor or frame.
    if !skip_space(&body).starts_with(b"{") || std::str::from_utf8(&body).is_err() {
        return Err(Error::InvalidResponse {
            operation: OPERATION,
            response: Some(ResponseDiagnostic::new(status, body)),
            issue: crate::ResponseIssue::Decode,
            source: None,
            context: crate::error::context!("LocalSyncEventSubscription::next", Receive),
        });
    }
    let header = serde_json::from_slice::<ErrorEnvelope>(&body).and_then(|envelope| {
        if envelope.error.is_some_and(|text| !text.is_empty()) {
            return Ok(None);
        }
        serde_json::from_slice(&body).map(Some)
    });
    match header {
        Ok(None) => Err(Error::Api {
            operation: OPERATION,
            response: ResponseDiagnostic::new(status, body),
            context: crate::error::context!("LocalSyncEventSubscription::next", Receive),
        }),
        Ok(Some(header)) => Ok((header, body)),
        Err(_) => Err(Error::InvalidResponse {
            operation: OPERATION,
            response: Some(ResponseDiagnostic::new(status, body)),
            issue: crate::ResponseIssue::Decode,
            source: None,
            context: crate::error::context!("LocalSyncEventSubscription::next", Receive),
        }),
    }
}

fn scan_batch(
    header: Header,
    body: &[u8],
    options: &LocalSyncEventOptions,
) -> Result<ScannedBatch> {
    let array = event_array(body).ok_or_else(invalid_batch)?;
    let frames = event_frames(array, options.max_events, options.max_buffer_bytes)?;
    let mut batch = ScannedBatch {
        header,
        frames: VecDeque::with_capacity(frames.len()),
        bytes: 0,
        holes: 0,
    };
    let mut previous = 0;
    for frame in frames {
        // Validate before delivery without retaining a batch of expanded JSON trees.
        let event: LocalSyncEvent = serde_json::from_slice(frame).map_err(|_| invalid_batch())?;
        if event.sequence <= previous || event.kind.is_empty() || event.time.is_empty() {
            return Err(invalid_batch());
        }
        if previous > 0 && event.sequence > previous + 1 {
            batch.holes += 1;
        }
        previous = event.sequence;
        batch.bytes += frame.len();
        batch.frames.push_back((previous, frame.into()));
    }
    if previous != 0 && previous != batch.header.cursor {
        return Err(invalid_batch());
    }
    Ok(batch)
}

#[derive(Default)]
struct Buffer {
    cancelled: bool,
    gap: Option<(EventGapReason, LocalSyncEventCursor)>,
    error: Option<Error>,
    tail: VecDeque<(u64, Box<[u8]>)>,
    generation: Option<String>,
    bytes: usize,
    holes: usize,
}
impl Buffer {
    fn len(&self) -> usize {
        self.tail.len()
            + self.holes
            + usize::from(self.gap.is_some())
            + usize::from(self.error.is_some())
    }
    fn clear(&mut self) {
        self.tail.clear();
        self.tail.shrink_to_fit();
        self.generation = None;
        self.gap = None;
        self.error = None;
        self.holes = 0;
        self.bytes = 0;
    }
    fn accept(&mut self, batch: ScannedBatch, observed: LocalSyncEventCursor) -> Result<()> {
        let sequence = observed.last_sequence;
        let reset = batch.header.reset || batch.header.cursor < sequence;
        let first = batch.frames.front().map(|(id, _)| *id);
        if !reset && first.is_some_and(|id| id <= sequence) {
            return Err(invalid_batch());
        }
        if reset || batch.header.missed || first.is_some_and(|id| id > sequence.saturating_add(1)) {
            let reason = if reset {
                EventGapReason::CursorReset
            } else {
                EventGapReason::MissingEvents
            };
            let mut resume = observed.clone();
            resume.last_sequence = first.map_or(batch.header.cursor, |id| id - 1);
            self.gap = Some((reason, resume));
        } else if first.is_none() && batch.header.cursor != sequence {
            return Err(invalid_batch());
        }
        self.generation = observed.engine_started_at;
        self.tail = batch.frames;
        self.bytes = batch.bytes;
        self.holes = batch.holes;
        Ok(())
    }

    fn pop(
        &mut self,
        cursor: &mut LocalSyncEventCursor,
    ) -> Option<Result<LocalSyncEventStreamItem>> {
        if self.gap.is_none() {
            if let Some((id, _)) = self.tail.front() {
                if *id > cursor.last_sequence.saturating_add(1) {
                    self.holes -= 1;
                    let mut resume = cursor.clone();
                    resume.last_sequence = id - 1;
                    self.gap = Some((EventGapReason::MissingEvents, resume));
                }
            }
        }
        if let Some((reason, resume_from)) = self.gap.take() {
            let previous = std::mem::replace(cursor, resume_from.clone());
            return Some(Ok(LocalSyncEventStreamItem::Gap(LocalSyncEventGap {
                reason,
                previous,
                resume_from,
            })));
        }
        if let Some(error) = self.error.take() {
            self.bytes = 0;
            return Some(Err(error));
        }
        let (sequence, frame) = self.tail.pop_front()?;
        self.bytes -= frame.len();
        let event = match serde_json::from_slice(&frame) {
            Ok(event) => event,
            Err(_) => {
                self.clear();
                return Some(Err(invalid_batch()));
            }
        };
        cursor.last_sequence = sequence;
        cursor.engine_started_at.clone_from(&self.generation);
        if self.tail.is_empty() {
            self.clear();
        }
        Some(Ok(LocalSyncEventStreamItem::Event {
            event,
            cursor: cursor.clone(),
        }))
    }
}

/// Independently cloneable cancellation handle; it sends no core command.
#[derive(Clone)]
pub struct LocalSyncEventCancellation {
    sender: watch::Sender<Buffer>,
}
impl LocalSyncEventCancellation {
    /// Cancel the pending read and end this subscription without stopping jobs.
    pub fn cancel(&self) {
        self.sender.send_modify(|buffer| {
            buffer.cancelled = true;
            buffer.clear();
        });
    }
}
impl fmt::Debug for LocalSyncEventCancellation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocalSyncEventCancellation(..)")
    }
}
/// Pull-driven, bounded event subscription with no background task or global
/// handler. Dropping a pending next future consumes no queued event. Errors end
/// this subscription after a gap and terminal error; resumption is explicit.
pub struct LocalSyncEventSubscription {
    client: Client,
    options: LocalSyncEventOptions,
    cursor: LocalSyncEventCursor,
    cancellation: LocalSyncEventCancellation,
    cancelled: watch::Receiver<Buffer>,
    ended: bool,
}
impl fmt::Debug for LocalSyncEventSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSyncEventSubscription")
            .field("buffered_items", &self.buffered_items())
            .field("buffered_bytes", &self.buffered_bytes())
            .finish_non_exhaustive()
    }
}

impl crate::sync::LocalSyncClient<'_> {
    /// Create an explicit pull-driven Local Sync subscription. With no resume
    /// cursor, the retained native history is requested from sequence zero;
    /// native missed/reset flags remain visible. No network read starts here.
    ///
    /// Call `next().await` to poll. Save `cursor()` only after handling each
    /// event or gap. Cancelling this subscription leaves the job running.
    ///
    /// ```no_run
    /// use verysync_sidecar::{Client, Result};
    /// use verysync_sidecar::sync::{LocalSyncEventOptions, LocalSyncEventSubscription};
    ///
    /// fn open(client: &Client) -> Result<LocalSyncEventSubscription> {
    ///     client.local_sync().subscribe_events(LocalSyncEventOptions::default())
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns `IdentityMismatch` for another device's cursor. Polling starts on demand. The
    /// Local Sync `EventByteBudget` bounds buffered data and poll errors arrive through `next`.
    pub fn subscribe_events(
        self,
        options: LocalSyncEventOptions,
    ) -> Result<LocalSyncEventSubscription> {
        if let Some(cursor) = &options.cursor {
            if cursor.device_id != self.0.instance().device_id {
                return Err(Error::IdentityMismatch {
                    expected: cursor.device_id.clone(),
                    actual: self.0.instance().device_id.clone(),
                    context: crate::error::context!("LocalSyncClient::subscribe_events", Verify),
                });
            }
        }
        let cursor = options
            .cursor
            .clone()
            .unwrap_or_else(|| LocalSyncEventCursor {
                device_id: self.0.instance().device_id.clone(),
                engine_started_at: None,
                last_sequence: 0,
            });
        let (sender, cancelled) = watch::channel(Buffer::default());
        let stream = LocalSyncEventSubscription {
            client: self.0.clone(),
            options,
            cursor,
            cancellation: LocalSyncEventCancellation { sender },
            cancelled,
            ended: false,
        };
        if stream.options.cursor.is_some() {
            let cursor = stream.cursor.clone();
            stream.gap(EventGapReason::ResumedContinuityUnverified, cursor);
        }
        Ok(stream)
    }
}

impl LocalSyncEventSubscription {
    /// Position of the last delivered event or gap. Empty polls keep the
    /// entire cursor unchanged, including the observed engine start time.
    pub fn cursor(&self) -> &LocalSyncEventCursor {
        &self.cursor
    }
    /// Number of buffered items; event count never exceeds the configured bound.
    pub fn buffered_items(&self) -> usize {
        self.cancelled.borrow().len()
    }
    /// Current retained batch bytes.
    pub fn buffered_bytes(&self) -> usize {
        self.cancelled.borrow().bytes
    }
    /// Clone a handle that can cancel an in-flight next call from another task.
    pub fn cancellation_handle(&self) -> LocalSyncEventCancellation {
        self.cancellation.clone()
    }
    /// End this subscription; no job, engine or other subscription is stopped.
    pub fn cancel(&self) {
        self.cancellation.cancel();
    }
    fn update_buffer(&self, update: impl FnOnce(&mut Buffer)) {
        // Only cancellation wakes a pending network read.
        self.cancellation.sender.send_if_modified(|buffer| {
            if !buffer.cancelled {
                update(buffer);
            }
            false
        });
    }
    fn gap(&self, reason: EventGapReason, resume_from: LocalSyncEventCursor) {
        self.update_buffer(|buffer| buffer.gap = Some((reason, resume_from)));
    }
    fn fail(&mut self, reason: EventGapReason, error: Error) {
        self.update_buffer(|buffer| {
            buffer.gap = Some((reason, self.cursor.clone()));
            let (error, bytes) = bounded_event_error(error, self.options.max_buffer_bytes);
            buffer.error = Some(error);
            buffer.bytes = bytes;
        });
        self.ended = true;
    }
    /// Read one actual event, continuity warning or terminal error. Reads are
    /// performed only while this future is polled. Cancellation drops the pending
    /// read. Dropping just this future lets you poll again. A request timeout
    /// delivered by the stream is terminal. Open a new subscription from the
    /// last processed cursor and refresh the affected jobs.
    ///
    /// # Errors
    ///
    /// The stream yields an error for a failed poll that cannot be recovered or `LimitExceeded`
    /// for an oversized event buffer. Inspect gap items separately from terminal failures.
    pub async fn next(&mut self) -> Option<Result<LocalSyncEventStreamItem>> {
        crate::error::at_entry!("LocalSyncEventSubscription::next",async move {
        loop {
            let mut next = None;
            self.cancellation.sender.send_if_modified(|buffer| {
                next = buffer.pop(&mut self.cursor);
                false
            });
            if next.is_some() || self.ended || self.cancelled.borrow().cancelled {
                return next;
            }
            let client = self.client.clone();
            let sequence = self.cursor.last_sequence;
            let wait = self.options.wait_seconds;
            let options = &self.options;
            let read = async move {
                let before = client.system_status().await?;
                let (status, body) = client.local_event_body(sequence, wait).await?;
                let (header, body) = read_header(status, body, options)?;
                let after = client.system_status().await?;
                if validate_generation(after.start_time.as_deref()).is_err() {
                    return Err(invalid_batch());
                }
                Ok::<_, Error>((
                    before.start_time,
                    scan_batch(header, &body, options).map_err(|error| match error {
                        Error::InvalidResponse { operation, .. } => Error::InvalidResponse {
                            operation,
                            response: Some(ResponseDiagnostic::new(status, body)),
                            issue: crate::ResponseIssue::Decode,
                            source: None,
                            context: crate::error::context!(
                                "LocalSyncEventSubscription::next",
                                Receive
                            ),
                        },
                        other => other,
                    })?,
                    after.start_time,
                ))
            };
            let read = crate::error::at_entry!("LocalSyncEventSubscription::next", read);
            let result = tokio::select! {biased; _=self.cancelled.changed()=>return None,result=read=>result};
            let (before, batch, after) = match result {
                Ok(value) => value,
                Err(error) => {
                    let reason = if matches!(
                        error,
                        Error::InvalidResponse { .. } | Error::LimitExceeded { .. }
                    ) {
                        EventGapReason::BatchUnavailable
                    } else {
                        EventGapReason::ConnectionInterrupted
                    };
                    self.fail(reason, error);
                    continue;
                }
            };
            let mut observed = self.cursor.clone();
            observed.engine_started_at = after.clone();
            if before != after {
                observed.last_sequence = 0;
                self.gap(EventGapReason::ObservationChanged, observed);
                continue;
            }
            let previous_position =
                self.cursor.last_sequence != 0 || self.cursor.engine_started_at.is_some();
            if previous_position && self.cursor.engine_started_at != after {
                observed.last_sequence = 0;
                self.gap(EventGapReason::EngineStartTimeChanged, observed);
                continue;
            }
            let mut accepted = Ok(());
            self.update_buffer(|buffer| accepted = buffer.accept(batch, observed));
            if let Err(error) = accepted {
                self.fail(EventGapReason::BatchUnavailable, error);
                continue;
            }
            if self.buffered_items() == 0 {
                tokio::select! {biased; _=self.cancelled.changed()=>return None,_=tokio::time::sleep(Duration::from_millis(10))=>()}
            }
        }
}).await
    }
}
impl Drop for LocalSyncEventSubscription {
    fn drop(&mut self) {
        self.cancel();
    }
}
fn invalid_batch() -> Error {
    Error::InvalidResponse {
        operation: "validate native Local Sync event sequence",
        response: None,
        issue: crate::ResponseIssue::Decode,
        source: None,
        context: crate::error::context!("LocalSyncEventSubscription::next", Receive),
    }
}

fn optional_job<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<LocalSyncJobId>, D::Error> {
    Option::<String>::deserialize(d)?
        .filter(|value| !value.is_empty())
        .as_deref()
        .map(LocalSyncJobId::parse)
        .transpose()
        .map_err(|_| serde::de::Error::custom("invalid native Local Sync event job identity"))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_global_event_empty_job_is_absent_but_action_zero_is_preserved() {
        let event:LocalSyncEvent=serde_json::from_value(serde_json::json!({"sequence":1,"jobId":"","type":"configuration_changed","time":"native-time","actionId":0})).unwrap();
        assert!(event.job_id.is_none());
        assert_eq!(event.action_id, Some(0));
    }

    fn cursor(generation: String) -> LocalSyncEventCursor {
        LocalSyncEventCursor {
            device_id: DeviceId::parse(
                "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA",
            )
            .unwrap(),
            engine_started_at: Some(generation),
            last_sequence: 0,
        }
    }

    #[test]
    fn resume_and_batch_bounds_count_utf8_bytes() {
        let options = LocalSyncEventOptions::default();
        let exact = "\u{e9}".repeat(128);
        assert!(options.clone().resume_from(cursor(exact.clone())).is_ok());
        for invalid in [format!("{exact}a"), " ".into(), "a\0b".into()] {
            assert!(options.clone().resume_from(cursor(invalid)).is_err());
        }
        let min = limits::MIN_LOCAL_SYNC_EVENT_BYTES;
        let budget = |bytes| crate::EventByteBudget::new(crate::EventBuffer::LocalSync, bytes);
        assert!(budget(min - 1).is_err());
        assert!(budget(limits::MAX_LOCAL_SYNC_EVENT_BYTES + 1).is_err());
        let options = options
            .byte_budget(budget(min).expect("valid minimum"))
            .expect("Local Sync budget");
        let oversized = format!(r#"{{"events":[{{"path":"{}"}}]}}"#, "x".repeat(min));
        let Err(error) = read_header(200, oversized.into_bytes(), &options) else {
            panic!("oversized event response was accepted");
        };
        assert_eq!(error.stage(), crate::ErrorStage::Receive);
        assert!(
            matches!(error, Error::LimitExceeded { limit, resource:crate::LimitResource::EventBytes, .. } if limit == min)
        );
        assert!(matches!(
            read_header(200, br#"["denied"]"#.to_vec(), &options),
            Err(Error::InvalidResponse { .. })
        ));
        assert!(matches!(
            read_header(200, br#"{"error":"denied"}"#.to_vec(), &options),
            Err(Error::Api { .. })
        ));
    }

    #[test]
    fn lazy_tail_releases_each_frame_and_cancellation_frees_capacity_immediately() {
        let first = r#"{"sequence":1,"type":"start","time":"now"}"#;
        let last = format!(
            r#"{{"sequence":3,"type":"end","time":"now","path":"{}"}}"#,
            "x".repeat(60000)
        );
        let body = format!(
            r#"{{"cursor":3,"extra":{{"events":[]}},"events":[{first}, {last}],"missed":false,"reset":false}}"#
        );
        let options = LocalSyncEventOptions::default()
            .byte_budget(
                crate::EventByteBudget::new(
                    crate::EventBuffer::LocalSync,
                    limits::MIN_LOCAL_SYNC_EVENT_BYTES,
                )
                .expect("valid minimum"),
            )
            .unwrap();
        let (header, body) = read_header(200, body.into_bytes(), &options).unwrap();
        let mut pending = Buffer::default();
        let mut position = cursor("generation".into());
        pending
            .accept(
                scan_batch(header, &body, &options).unwrap(),
                position.clone(),
            )
            .unwrap();
        assert_eq!(
            (pending.len(), pending.bytes),
            (3, first.len() + last.len())
        );
        assert!(matches!(
            pending.pop(&mut position),
            Some(Ok(LocalSyncEventStreamItem::Event { .. }))
        ));
        assert_eq!((pending.len(), pending.bytes), (2, last.len()));
        assert!(matches!(
            pending.pop(&mut position),
            Some(Ok(LocalSyncEventStreamItem::Gap(_)))
        ));
        assert_eq!((pending.len(), pending.bytes), (1, last.len()));
        let (sender, receiver) = watch::channel(pending);
        let cancel = LocalSyncEventCancellation { sender };
        cancel.clone().cancel();
        let state = receiver.borrow();
        assert!(state.cancelled);
        assert_eq!((state.len(), state.bytes, state.tail.capacity()), (0, 0, 0));
        assert_eq!(position.last_sequence, 2);
    }
}

#[test]
fn local_cursor_binds_identity_and_sequence() -> Result<()> {
    let device = DeviceId::parse(&["AAAAAAA"; 8].join("-"))?;
    let cursor = LocalSyncEventCursor::new(device.clone(), Some("generation".into()), 7)?;
    assert_eq!(cursor.device_id(), &device);
    assert_eq!(cursor.last_sequence(), 7);
    assert_eq!(cursor.engine_started_at(), Some("generation"));
    assert!(LocalSyncEventCursor::new(device, Some(" ".into()), 0).is_err());
    Ok(())
}
