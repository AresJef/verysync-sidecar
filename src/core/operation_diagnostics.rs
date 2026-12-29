//! Bounded, credential-free diagnostics for one SDK operation.

use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use serde::Serialize;
use tokio::time::Instant;

use crate::{
    operation_summary::operation_cause, Error, OperationCompletion, OperationPhase, Result,
};

const MAX_EVENTS: usize = 32;
const MAX_BYTES: usize = 16 * 1024;
static NEXT_OPERATION_ID: Mutex<Option<u64>> = Mutex::new(Some(1));

/// Opaque identifier for one private download staging attempt.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct DownloadStagingToken([u8; 16]);

impl DownloadStagingToken {
    pub(crate) fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Borrow the bytes of the staging identifier.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    fn hex<'a>(&self, buffer: &'a mut [u8; 32]) -> &'a str {
        crate::internal::hex_digest::encode_into(&self.0, buffer)
    }
}

impl fmt::Display for DownloadStagingToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.hex(&mut [0; 32]))
    }
}

impl fmt::Debug for DownloadStagingToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl Serialize for DownloadStagingToken {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.hex(&mut [0; 32]))
    }
}

/// A failure classified without copying error strings or upstream bodies.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "cause", rename_all = "snake_case")]
#[non_exhaustive]
pub enum OperationDiagnosticCause {
    /// An upstream license envelope supplied this explicit native code.
    License {
        /// The actual code returned by the fixed engine.
        code: i64,
    },
    /// The reply supplied an HTTP status. A denied status alone does not identify a license.
    Http {
        /// The actual HTTP status.
        status: u16,
    },
    /// The selected phase reached its time limit.
    Timeout,
    /// The application cancelled its wait.
    WaitCancelled,
    /// The selected identity no longer matches the original identity.
    IdentityMismatch,
    /// A required local read or write failed.
    LocalIo,
    /// The request or response transport failed.
    Transport,
    /// The bounded response was too large to obtain completely.
    ResponseLimit,
    /// Another typed cause was preserved by the operation's original report.
    Other,
}

impl OperationDiagnosticCause {
    /// Classify an SDK error while leaving its original cause chain intact.
    pub fn from_error(error: &Error) -> Self {
        match operation_cause(error) {
            Error::LicenseRequired { code, .. } => Self::License { code: *code },
            Error::Authentication { status, .. } => Self::Http { status: *status },
            Error::AccessDenied { response, .. }
            | Error::Http { response, .. }
            | Error::Api { response, .. } => Self::Http {
                status: response.status(),
            },
            Error::Timeout { .. } => Self::Timeout,
            Error::Cancelled { .. } => Self::WaitCancelled,
            Error::IdentityMismatch { .. } => Self::IdentityMismatch,
            Error::LocalIo { .. } => Self::LocalIo,
            Error::Transport { .. } => Self::Transport,
            Error::LimitExceeded {
                resource:
                    crate::LimitResource::ResponseHeaderBytes
                    | crate::LimitResource::ResponseHeaderCount
                    | crate::LimitResource::ResponseBodyBytes,
                ..
            } => Self::ResponseLimit,
            cause => cause
                .http_status()
                .map_or(Self::Other, |status| Self::Http { status }),
        }
    }
}

/// A write stage counted at its actual SDK dispatch boundary.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OperationDiagnosticWrite {
    /// The workflow's selected management change.
    Management,
    /// The separate GUI sign-in that verifies a new credential.
    GuiLogin,
    /// A fixed archive upload to the original owned program.
    ProgramUpload,
    /// The original owned generation's graceful shutdown request.
    NormalShutdown,
}

/// A typed observation from one operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "event", content = "detail", rename_all = "snake_case")]
#[non_exhaustive]
pub enum OperationDiagnosticEventKind {
    /// The SDK reached a reported operation phase.
    Phase(OperationPhase),
    /// The SDK observed a typed failure.
    Failure(OperationDiagnosticCause),
    /// An operation-specific read established a verification fact.
    VerifiedRead,
    /// The request entered transport.
    Write(OperationDiagnosticWrite),
    /// The observed response boundary for a modifying request.
    Response {
        /// Actual status from the response headers.
        status: u16,
        /// Whether the whole bounded body was obtained.
        complete: bool,
    },
    /// Private staging setup failed before a download body was requested.
    DownloadStagingSetupFailed {
        /// One-based staging attempt number.
        attempt: u16,
        /// Identifier generated for this attempt, if setup reached that point.
        staging_id: Option<DownloadStagingToken>,
        /// Classified setup error.
        cause: OperationDiagnosticCause,
        /// Numeric OS error from a local I/O failure, when available.
        raw_os_error: Option<i32>,
        /// Whether the SDK verified removal of the directory it just created.
        rollback_complete: bool,
        /// Whether the SDK is about to wait before another setup attempt.
        will_retry: bool,
    },
    /// Private staging setup succeeded before the download body was requested.
    DownloadStagingReady {
        /// One-based staging attempt number.
        attempt: u16,
        /// Identifier of the private staging directory.
        staging_id: DownloadStagingToken,
    },
    /// The SDK established a final completion classification.
    Finished(OperationCompletion),
}

/// One redacted event, with monotonic time relative to the operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct OperationDiagnosticEvent {
    /// Stable sequence within the operation, including gaps caused by truncation.
    pub sequence: u64,
    /// Time since the operation began, in milliseconds.
    pub elapsed_millis: u64,
    /// Time remaining in the original deadline, in milliseconds.
    pub remaining_millis: u64,
    /// Latest reported phase at this event, when available.
    pub phase: Option<OperationPhase>,
    /// The typed observation. It holds no input, response or credential text.
    pub kind: OperationDiagnosticEventKind,
}

/// One bounded snapshot. Keep it privately if you need it after this process exits.
#[derive(Clone, Serialize)]
#[non_exhaustive]
pub struct OperationDiagnosticSnapshot {
    schema: u8,
    /// Process-local identity of the first operation to claim this capture.
    /// A capture that has not been claimed has no identity.
    pub operation_id: Option<u64>,
    /// Retained events in their actual sequence, up to 32.
    pub events: Vec<OperationDiagnosticEvent>,
    /// Number of earlier events dropped to keep the snapshot bounded.
    pub omitted_events: u64,
    /// Sequence of the first failure. This event is protected from eviction.
    pub first_failure: Option<u64>,
    /// Sequence of the last confirmed verification read.
    pub last_verified_read: Option<u64>,
    /// SDK writes at named phases, including writes whose events were dropped.
    /// Server receipt requires a separate observation.
    pub writes: BTreeMap<OperationDiagnosticWrite, u64>,
    /// The final known classification, when the operation provides one.
    pub completion: Option<OperationCompletion>,
}
crate::internal::redact::private_debug!(OperationDiagnosticSnapshot);

impl OperationDiagnosticSnapshot {
    /// Encode the redacted snapshot as versioned JSON of at most 16 KiB.
    /// The SDK does not persist the resulting bytes.
    ///
    /// # Errors
    ///
    /// Returns `EncodingFailed` if serialization fails or `LimitExceeded` if the encoded data
    /// exceeds its byte budget.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.events.len() > MAX_EVENTS {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::DiagnosticEvents,
                limit: MAX_EVENTS,
                context: crate::error::context!("OperationDiagnosticSnapshot::encode", Dispatch),
            });
        }
        let bytes = serde_json::to_vec(self).map_err(|source| Error::EncodingFailed {
            source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
            context: crate::error::context!("OperationDiagnosticSnapshot::encode", Dispatch),
        })?;
        if bytes.len() > MAX_BYTES {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::DiagnosticBytes,
                limit: MAX_BYTES,
                context: crate::error::context!("OperationDiagnosticSnapshot::encode", Dispatch),
            });
        }
        Ok(bytes)
    }
}

/// An optional, in-memory diagnostic capture for a single operation.
///
/// Allocate a fresh capture for each call. If multiple calls reuse one capture,
/// the first one keeps it. The other calls still run normally. No logger,
/// subscriber, file or network connection is installed by this capture.
#[derive(Clone, Debug, Default)]
pub struct OperationDiagnostics(Arc<Mutex<DiagnosticState>>);

#[derive(Debug, Default)]
struct DiagnosticState {
    operation_id: Option<u64>,
    count: u64,
    omitted: u64,
    phase: Option<OperationPhase>,
    events: VecDeque<OperationDiagnosticEvent>,
    first_failure: Option<u64>,
    first_staging_failure: Option<u64>,
    last_verified_read: Option<u64>,
    writes: BTreeMap<OperationDiagnosticWrite, u64>,
    completion: Option<OperationCompletion>,
}

impl OperationDiagnostics {
    /// Create a fresh capture. Pass a clone to one operation's options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Read the retained events without I/O. Before a call claims the capture,
    /// the snapshot has no operation ID. Later snapshots keep the same ID.
    pub fn snapshot(&self) -> OperationDiagnosticSnapshot {
        let state = self.lock();
        OperationDiagnosticSnapshot {
            schema: 1,
            operation_id: state.operation_id,
            events: state.events.iter().copied().collect(),
            omitted_events: state.omitted,
            first_failure: state.first_failure,
            last_verified_read: state.last_verified_read,
            writes: state.writes.clone(),
            completion: state.completion,
        }
    }

    fn lock(&self) -> MutexGuard<'_, DiagnosticState> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(crate) fn begin(&self, started: Instant, deadline: Instant) -> Option<DiagnosticRun> {
        let mut state = self.lock();
        if state.operation_id.is_some() {
            return None;
        }
        state.operation_id = Some(next_operation_id(&NEXT_OPERATION_ID)?);
        Some(DiagnosticRun {
            log: self.clone(),
            started,
            deadline,
        })
    }
}

fn next_operation_id(counter: &Mutex<Option<u64>>) -> Option<u64> {
    let mut next = counter.lock().unwrap_or_else(|error| error.into_inner());
    let id = (*next)?;
    *next = id.checked_add(1);
    Some(id)
}

#[derive(Clone)]
pub(crate) struct DiagnosticRun {
    log: OperationDiagnostics,
    started: Instant,
    deadline: Instant,
}

impl DiagnosticRun {
    pub(crate) fn record(&self, kind: OperationDiagnosticEventKind) {
        use OperationDiagnosticEventKind::*;
        let mut state = self.log.lock();
        let now = Instant::now();
        let sequence = state.count;
        state.count = sequence.saturating_add(1);
        match kind {
            Phase(phase) => state.phase = Some(phase),
            Failure(_) if state.first_failure.is_none() => state.first_failure = Some(sequence),
            DownloadStagingSetupFailed { .. } if state.first_staging_failure.is_none() => {
                state.first_staging_failure = Some(sequence);
            }
            VerifiedRead => state.last_verified_read = Some(sequence),
            Write(stage) => {
                let count = state.writes.entry(stage).or_default();
                *count = count.saturating_add(1);
            }
            Finished(completion) => state.completion = Some(completion),
            _ => {}
        }
        if state.events.len() == MAX_EVENTS {
            if let Some(index) = state.events.iter().position(|event| {
                Some(event.sequence) != state.first_failure
                    && Some(event.sequence) != state.first_staging_failure
                    && Some(event.sequence) != state.last_verified_read
            }) {
                state.events.remove(index);
                state.omitted = state.omitted.saturating_add(1);
            }
        }
        let phase = state.phase;
        state.events.push_back(OperationDiagnosticEvent {
            sequence,
            elapsed_millis: millis(now.saturating_duration_since(self.started)),
            remaining_millis: millis(self.deadline.saturating_duration_since(now)),
            phase,
            kind,
        });
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OperationOptions;
    use std::io;

    #[test]
    fn operation_id_counter_returns_the_last_id_without_wrapping() {
        let counter = Mutex::new(Some(u64::MAX));
        assert_eq!(next_operation_id(&counter), Some(u64::MAX));
        assert_eq!(next_operation_id(&counter), None);
        assert_eq!(next_operation_id(&counter), None);
    }

    #[test]
    fn a_capture_keeps_the_identity_and_events_of_its_first_operation() {
        let trace = OperationDiagnostics::new();
        let other = OperationDiagnostics::new();
        let started = Instant::now();
        let deadline = started + Duration::from_secs(8);
        assert_eq!(trace.snapshot().operation_id, None);

        let first = trace.begin(started, deadline).unwrap();
        first.record(OperationDiagnosticEventKind::VerifiedRead);
        let snapshot = trace.snapshot();
        let id = snapshot.operation_id.unwrap();
        assert_ne!(id, 0);
        let second = other.begin(started, deadline).unwrap();
        second.record(OperationDiagnosticEventKind::Failure(
            OperationDiagnosticCause::LocalIo,
        ));
        assert!(other.snapshot().operation_id.unwrap() > id);
        assert!(trace.begin(started, deadline).is_none());
        assert_eq!(
            trace.snapshot().encode().unwrap(),
            snapshot.encode().unwrap()
        );
    }

    #[test]
    fn staging_token_uses_the_same_lowercase_hex_in_all_formats() {
        let bytes = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let token = DownloadStagingToken::from_bytes(bytes);
        let expected = "00112233445566778899aabbccddeeff";
        assert_eq!(token.as_bytes(), &bytes);
        assert_eq!(token.to_string(), expected);
        assert_eq!(format!("{token:?}"), expected);
        assert_eq!(serde_json::to_value(token).unwrap(), expected);
    }

    #[tokio::test]
    async fn staging_overflow_retains_first_setup_failure_without_error_text() -> Result<()> {
        let trace = OperationDiagnostics::new();
        let context =
            OperationOptions::new(crate::NonZeroTimeout::new(Duration::from_secs(8)).unwrap())
                .with_diagnostics(trace.clone())
                .start()?;
        let token = DownloadStagingToken::from_bytes([0xfe; 16]);
        let raw_error = io::Error::from_raw_os_error(i32::MIN);
        let raw_text = raw_error.to_string();
        let error = Error::LocalIo {
            operation: "/private/staging-fixture",
            source: raw_error,
            context: crate::error::context!("OperationDiagnostics::snapshot", Persist),
        };
        context.note_download_staging_setup_failed(1, Some(token), &error, true, true);
        let first = trace.snapshot().events[0];
        let private_error = Error::LocalIo {
            operation: "/private/staging-fixture",
            source: io::Error::other("synthetic credential and original I/O message"),
            context: crate::error::context!("OperationDiagnostics::snapshot", Persist),
        };
        for attempt in 2..=40 {
            context.note_download_staging_setup_failed(
                attempt,
                Some(token),
                &private_error,
                false,
                false,
            );
        }
        let staging_only = trace.snapshot();
        assert_eq!(staging_only.events.len(), MAX_EVENTS);
        assert_eq!(staging_only.omitted_events, 8);
        assert_eq!(staging_only.events[0], first);
        assert_eq!(staging_only.first_failure, None);
        assert_eq!(staging_only.last_verified_read, None);
        let staging_json = staging_only.encode()?;
        assert!(staging_json.len() <= MAX_BYTES);
        let staging_json = String::from_utf8(staging_json).unwrap();
        let staging_debug = format!("{trace:?} {staging_only:?}");

        context.note_diagnostic_failure(&private_error);
        context.note_verified_read();
        context.note_verified_read();
        for _ in 0..40 {
            context.note_download_staging_ready(u16::MAX, token);
        }
        let snapshot = trace.snapshot();
        assert_eq!(snapshot.events.len(), MAX_EVENTS);
        assert_eq!(snapshot.events[0], first);
        assert_eq!(
            snapshot.events[1].kind,
            OperationDiagnosticEventKind::Failure(OperationDiagnosticCause::LocalIo)
        );
        assert_eq!(snapshot.first_failure, Some(snapshot.events[1].sequence));
        assert_eq!(
            snapshot.events[2].kind,
            OperationDiagnosticEventKind::VerifiedRead
        );
        assert_eq!(snapshot.last_verified_read, Some(42));
        assert_eq!(
            snapshot.last_verified_read,
            Some(snapshot.events[2].sequence)
        );
        assert!(snapshot
            .events
            .windows(2)
            .all(|pair| pair[0].sequence < pair[1].sequence));
        let json = snapshot.encode()?;
        assert!(json.len() <= MAX_BYTES);
        let json = String::from_utf8(json).unwrap();
        let debug = format!("{trace:?} {snapshot:?}");
        for private in [
            "/private/staging-fixture",
            "synthetic credential",
            "original I/O message",
            &raw_text,
        ] {
            assert!(!staging_json.contains(private));
            assert!(!staging_debug.contains(private));
            assert!(!json.contains(private));
            assert!(!debug.contains(private));
        }
        Ok(())
    }
}
