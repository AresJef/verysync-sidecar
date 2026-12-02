//! Bounded, credential-free diagnostics for one SDK operation.

use std::{
    collections::{BTreeMap, VecDeque},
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
            Error::Authentication { status } => Self::Http { status: *status },
            Error::AccessDenied { response }
            | Error::Http { response }
            | Error::Api { response, .. } => Self::Http {
                status: response.status(),
            },
            Error::Timeout { .. } => Self::Timeout,
            Error::OperationWaitCancelled { .. } => Self::WaitCancelled,
            Error::IdentityMismatch { .. } => Self::IdentityMismatch,
            Error::LocalIo { .. } => Self::LocalIo,
            Error::Transport { .. } => Self::Transport,
            Error::ResponseTooLarge { .. } => Self::ResponseLimit,
            _ => Self::Other,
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
#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct OperationDiagnosticSnapshot {
    schema: u8,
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

impl OperationDiagnosticSnapshot {
    /// Encode the redacted snapshot as versioned JSON of at most 16 KiB.
    /// The SDK does not persist the resulting bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.events.len() > MAX_EVENTS {
            return Err(Error::ManagedFailure {
                reason: "operation diagnostics exceeded their export bound",
            });
        }
        let bytes = serde_json::to_vec(self).map_err(|_| Error::ManagedFailure {
            reason: "the operation diagnostics could not be encoded",
        })?;
        if bytes.len() > MAX_BYTES {
            return Err(Error::ManagedFailure {
                reason: "operation diagnostics exceeded their export bound",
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
    claimed: bool,
    count: u64,
    omitted: u64,
    phase: Option<OperationPhase>,
    events: VecDeque<OperationDiagnosticEvent>,
    first_failure: Option<u64>,
    last_verified_read: Option<u64>,
    writes: BTreeMap<OperationDiagnosticWrite, u64>,
    completion: Option<OperationCompletion>,
}

impl OperationDiagnostics {
    /// Create a fresh capture. Pass a clone to one operation's options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Read the currently retained state without performing I/O.
    pub fn snapshot(&self) -> OperationDiagnosticSnapshot {
        let state = self.lock();
        OperationDiagnosticSnapshot {
            schema: 1,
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
        if state.claimed {
            return None;
        }
        state.claimed = true;
        Some(DiagnosticRun {
            log: self.clone(),
            started,
            deadline,
        })
    }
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
