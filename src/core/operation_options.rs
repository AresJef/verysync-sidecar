use crate::internal::callback::GuardedDrop;
use std::{fmt, future::Future, pin::Pin, sync::Arc, time::Duration};

use tokio::{
    sync::{mpsc, watch},
    time::Instant,
};

use crate::{
    operation_diagnostics::DiagnosticRun, DownloadStagingToken, Error, LocalSyncRunReceipt,
    OperationDiagnosticCause, OperationDiagnosticEventKind, OperationDiagnosticWrite,
    OperationDiagnostics, Result, UpgradeCheckpoint,
};

// An elapsed internal budget is a timeout, even when the next public API
// rejects a caller-supplied zero duration as invalid configuration.
pub(crate) fn remaining_until(deadline: Instant, operation: &'static str) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or(Error::Timeout {
            operation,
            source: None,
            context: crate::error::context!("OperationOptions::new", Receive),
        })
}

use crate::{CallbackError, CallbackKind, ControlOperationReceipt};

type Saved<'a> = Pin<Box<dyn Future<Output = std::result::Result<(), CallbackError>> + Send + 'a>>;
type SaveUpgrade = dyn Fn(UpgradeCheckpoint) -> Saved<'static> + Send + Sync;
type SaveLocalSync = dyn Fn(LocalSyncRunReceipt) -> Saved<'static> + Send + Sync;

/// Borrowed persistence callback for control operation evidence.
pub struct CheckpointSink<'a>(Box<dyn FnMut(ControlOperationReceipt) -> Saved<'a> + Send + 'a>);
impl fmt::Debug for CheckpointSink<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CheckpointSink([REDACTED])")
    }
}

impl<'a> CheckpointSink<'a> {
    /// Wrap a caller-owned asynchronous checkpoint writer.
    pub fn new<F, Fut, E>(save: F) -> Self
    where
        F: FnMut(ControlOperationReceipt) -> Fut + Send + 'a,
        Fut: Future<Output = std::result::Result<(), E>> + Send + 'a,
        E: std::error::Error + Send + Sync + 'static,
    {
        let mut save = GuardedDrop::new(save);
        Self(Box::new(move |receipt| erase(save.get_mut()(receipt))))
    }
    pub(crate) async fn persist(&mut self, receipt: ControlOperationReceipt) -> Result<()> {
        persist(CallbackKind::ControlCheckpoint, || (self.0)(receipt)).await
    }
}

fn erase<'a, E: std::error::Error + Send + Sync + 'static>(
    future: impl Future<Output = std::result::Result<(), E>> + Send + 'a,
) -> Saved<'a> {
    Box::pin(async move { future.await.map_err(CallbackError::new) })
}

async fn persist<'a>(kind: CallbackKind, make: impl FnOnce() -> Saved<'a> + Send) -> Result<()> {
    let context = || match kind {
        CallbackKind::ControlCheckpoint => {
            crate::error::context!("CheckpointSink::new", Persist, Some("save"))
        }
        CallbackKind::UpgradeCheckpoint(_) => crate::error::context!(
            "OperationOptions::save_upgrade_checkpoints",
            Persist,
            Some("save")
        ),
        CallbackKind::LocalSyncReceipt => crate::error::context!(
            "OperationOptions::save_local_sync_receipt",
            Persist,
            Some("save")
        ),
    };
    match crate::internal::callback::invoke(make).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(source)) => Err(Error::CallbackFailed {
            kind,
            source,
            context: context(),
        }),
        Err(_) => Err(Error::CallbackPanicked {
            kind,
            context: context(),
        }),
    }
}

/// A reported phase of a high-level operation. A full progress queue may miss
/// updates. Inspect the returned report for final evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OperationPhase {
    /// Read current state and check preconditions.
    Checking,
    /// A transient read failed and a bounded retry is pending.
    WaitingToRetry,
    /// The authorized request is being handed to the transport.
    Submitting,
    /// Read the current facts after submission.
    Verifying,
    /// Start the selected program and establish readiness.
    Starting,
    /// The call is returning its report.
    Finished,
}

/// How far an operation met the caller's selected goal.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OperationCompletion {
    /// All of the selected conditions were verified.
    Completed,
    /// At least one condition was verified and another remains open.
    PartiallyCompleted,
    /// The available evidence shows the selected goal was not reached.
    GoalNotMet,
    /// The operation cannot establish whether the selected goal was reached.
    Unconfirmed,
}

/// How a high-level operation handled an observed first read failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ReadRetryDecision {
    /// The caller or selected client kept single-attempt behavior.
    Disabled,
    /// The cause does not permit another read for this operation.
    CauseNotEligible,
    /// The operation cannot wait for the retry within its deadline.
    InsufficientTime,
    /// The client and its clones exhausted their allowance. Clients that opt
    /// into transient reads share the allowance across the device in this process.
    SharedBudgetExhausted,
    /// The operation could proceed to its bounded retry phase.
    Permitted,
}

/// Facts about one modifying request at its transport boundary.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct ManagementWriteEvidence {
    /// The request entered the transport. Server receipt requires more evidence.
    pub dispatched: bool,
    /// The actual status from response headers, when available.
    pub status: Option<u16>,
    /// Whether the SDK obtained the complete bounded response.
    pub response_complete: bool,
}

/// Per-call options for a high-level business operation.
#[derive(Clone)]
pub struct OperationOptions {
    timeout: Duration,
    pub(crate) allow_read_retry: bool,
    cancel: Option<watch::Receiver<bool>>,
    progress: Option<mpsc::Sender<OperationPhase>>,
    save_upgrade: Option<Arc<SaveUpgrade>>,
    save_local_sync: Option<Arc<SaveLocalSync>>,
    diagnostics: Option<OperationDiagnostics>,
}

impl OperationOptions {
    /// Set one total timeout for queues, reads, writes and verification.
    pub fn new(timeout: NonZeroTimeout) -> Self {
        Self {
            timeout: timeout.as_duration(),
            allow_read_retry: true,
            cancel: None,
            progress: None,
            save_upgrade: None,
            save_local_sync: None,
            diagnostics: None,
        }
    }

    /// Retain single-attempt reads even on a handle with transient reads enabled.
    pub fn without_read_retry(mut self) -> Self {
        self.allow_read_retry = false;
        self
    }

    /// Stop waiting when the receiver becomes true. Keep it true until the call
    /// returns. Closing the sender alone does not cancel the wait. An already
    /// submitted native operation can keep running.
    pub fn cancel_wait_on(mut self, signal: watch::Receiver<bool>) -> Self {
        self.cancel = Some(signal);
        self
    }

    /// Send phase updates without waiting. An update is dropped if the queue
    /// is full or closed. Use the returned report for the operation result.
    pub fn report_progress_to(mut self, progress: mpsc::Sender<OperationPhase>) -> Self {
        self.progress = Some(progress);
        self
    }

    /// Require the fixed upgrade workflows to save private request checkpoints.
    ///
    /// `ManagedInstance::upload_kernel_upgrade` saves only the pre-upload
    /// intent. Persist its returned receipt yourself. Both `install_kernel_upgrade`
    /// and `upgrade_kernel_and_wait_ready` also save `RequestFinished`.
    ///
    /// Store the two stages in separate slots keyed by the operation ID. A
    /// pre-upload save failure prevents dispatch. If its future is cancelled,
    /// the application may still finish an already started storage write.
    /// Separate slots prevent that late write from overwriting the returned
    /// request state. Keep the callback asynchronous and independent of the
    /// instance's mutation lock. Storage receives evidence, not ownership or
    /// credentials.
    pub fn save_upgrade_checkpoints<Save, Saved, E>(mut self, save: Save) -> Self
    where
        Save: Fn(UpgradeCheckpoint) -> Saved + Send + Sync + 'static,
        Saved: Future<Output = std::result::Result<(), E>> + Send + 'static,
        E: std::error::Error + Send + Sync + 'static,
    {
        let save = GuardedDrop::new(save);
        self.save_upgrade = Some(Arc::new(move |checkpoint| erase(save.get()(checkpoint))));
        self
    }

    /// Save the exact Local Sync run receipt as soon as its reply is validated.
    ///
    /// The callback is invoked at most once. A request with a missing reply
    /// has no exact run receipt to save. Receipt storage and result reads share
    /// the original deadline and can proceed together. If saving fails, the
    /// report still contains the original receipt and any verified results.
    /// Reopening this receipt provides evidence for read-only observation.
    pub fn save_local_sync_receipt<Save, Saved, E>(mut self, save: Save) -> Self
    where
        Save: Fn(LocalSyncRunReceipt) -> Saved + Send + Sync + 'static,
        Saved: Future<Output = std::result::Result<(), E>> + Send + 'static,
        E: std::error::Error + Send + Sync + 'static,
    {
        let save = GuardedDrop::new(save);
        self.save_local_sync = Some(Arc::new(move |receipt| erase(save.get()(receipt))));
        self
    }

    /// Capture bounded, redacted diagnostics for one operation.
    /// The capture stays in memory and leaves application logging to the caller.
    pub fn with_diagnostics(mut self, diagnostics: OperationDiagnostics) -> Self {
        self.diagnostics = Some(diagnostics);
        self
    }

    pub(crate) fn start(self) -> Result<OperationContext> {
        crate::error::require_runtime(crate::error::context!("OperationOptions::new", Preflight))?;
        let started = Instant::now();
        let deadline = started
            .checked_add(self.timeout)
            .ok_or(Error::InvalidInput {
                reason: "the operation deadline must be positive and representable",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!("OperationOptions::new", Validate, Some("timeout")),
            })?;
        let diagnostics = self
            .diagnostics
            .as_ref()
            .and_then(|trace| trace.begin(started, deadline));
        Ok(OperationContext {
            started,
            deadline,
            options: self,
            diagnostics,
        })
    }
}

impl fmt::Debug for OperationOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperationOptions")
            .field("timeout", &self.timeout)
            .field("allow_read_retry", &self.allow_read_retry)
            .field("cancellation_configured", &self.cancel.is_some())
            .field("progress_configured", &self.progress.is_some())
            .field("upgrade_storage_configured", &self.save_upgrade.is_some())
            .field(
                "local_sync_storage_configured",
                &self.save_local_sync.is_some(),
            )
            .field("diagnostics_configured", &self.diagnostics.is_some())
            .finish()
    }
}

pub(crate) struct OperationContext {
    pub(crate) started: Instant,
    pub(crate) deadline: Instant,
    options: OperationOptions,
    diagnostics: Option<DiagnosticRun>,
}

impl OperationContext {
    pub(crate) fn dispatch_deadline(&self) -> Instant {
        self.started
            + self
                .deadline
                .duration_since(self.started)
                .mul_f64(2.0 / 3.0)
    }

    pub(crate) fn read_retries_enabled(&self, handle_enabled: bool) -> bool {
        handle_enabled && self.options.allow_read_retry
    }

    pub(crate) fn cancelled_on(&self) -> Option<watch::Receiver<bool>> {
        self.options.cancel.clone()
    }

    pub(crate) fn progress_sender(&self) -> Option<mpsc::Sender<OperationPhase>> {
        self.options.progress.clone()
    }

    pub(crate) fn diagnostic_run(&self) -> Option<DiagnosticRun> {
        self.diagnostics.clone()
    }

    pub(crate) fn phase(&self, phase: OperationPhase) {
        self.note_diagnostic_event(OperationDiagnosticEventKind::Phase(phase));
        if let Some(progress) = &self.options.progress {
            let _ = progress.try_send(phase);
        }
    }

    fn note_diagnostic_event(&self, event: OperationDiagnosticEventKind) {
        if let Some(trace) = &self.diagnostics {
            trace.record(event);
        }
    }

    pub(crate) fn note_diagnostic_write(&self, stage: OperationDiagnosticWrite) {
        self.note_diagnostic_event(OperationDiagnosticEventKind::Write(stage));
    }

    pub(crate) fn note_diagnostic_response(&self, status: u16, complete: bool) {
        self.note_diagnostic_event(OperationDiagnosticEventKind::Response { status, complete });
    }

    pub(crate) fn note_diagnostic_failure(&self, error: &Error) {
        if let Some(trace) = &self.diagnostics {
            trace.record(OperationDiagnosticEventKind::Failure(
                OperationDiagnosticCause::from_error(error),
            ));
        }
    }

    pub(crate) fn note_download_staging_setup_failed(
        &self,
        attempt: u16,
        staging_id: Option<DownloadStagingToken>,
        error: &Error,
        rollback_complete: bool,
        will_retry: bool,
    ) {
        if let Some(trace) = &self.diagnostics {
            let raw_os_error = match error {
                Error::LocalIo { source, .. } => source.raw_os_error(),
                _ => None,
            };
            trace.record(OperationDiagnosticEventKind::DownloadStagingSetupFailed {
                attempt,
                staging_id,
                cause: OperationDiagnosticCause::from_error(error),
                raw_os_error,
                rollback_complete,
                will_retry,
            });
        }
    }

    pub(crate) fn note_download_staging_ready(
        &self,
        attempt: u16,
        staging_id: DownloadStagingToken,
    ) {
        self.note_diagnostic_event(OperationDiagnosticEventKind::DownloadStagingReady {
            attempt,
            staging_id,
        });
    }

    pub(crate) fn note_verified_read(&self) {
        self.note_diagnostic_event(OperationDiagnosticEventKind::VerifiedRead);
    }

    pub(crate) fn finish_diagnostics(&self, completion: OperationCompletion) {
        self.note_diagnostic_event(OperationDiagnosticEventKind::Finished(completion));
    }

    pub(crate) async fn save_upgrade(
        &self,
        deadline: Instant,
        make_checkpoint: impl FnOnce() -> UpgradeCheckpoint,
    ) -> Result<()> {
        const SAVE: &str = "save the private upgrade checkpoint";
        if let Some(save) = &self.options.save_upgrade {
            self.wait(deadline, SAVE, async {
                let checkpoint = make_checkpoint();
                persist(CallbackKind::UpgradeCheckpoint(checkpoint.stage), || {
                    save(checkpoint)
                })
                .await
            })
            .await?;
        }
        Ok(())
    }

    pub(crate) async fn save_local_sync(&self, receipt: &LocalSyncRunReceipt) -> Result<()> {
        const SAVE: &str = "save the private Local Sync run receipt";
        if let Some(save) = &self.options.save_local_sync {
            self.wait(self.deadline, SAVE, async {
                persist(CallbackKind::LocalSyncReceipt, || save(receipt.clone())).await
            })
            .await?;
        }
        Ok(())
    }

    pub(crate) async fn wait<T>(
        &self,
        deadline: Instant,
        operation: &'static str,
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let deadline = deadline.min(self.deadline);
        let mut signal = self.options.cancel.clone();
        let cancelled = async move {
            if let Some(signal) = &mut signal {
                if signal.wait_for(|requested| *requested).await.is_ok() {
                    return;
                }
            }
            std::future::pending::<()>().await;
        };
        let timeout = || Error::Timeout {
            operation,
            source: None,
            context: crate::ErrorContext::request(operation, crate::ErrorStage::Receive),
        };
        let result = crate::internal::http::observed_wait(async {
            tokio::select! {
                biased;
                _ = cancelled => Err(Error::Cancelled {
                    operation,
                    context: crate::ErrorContext::request(operation, crate::ErrorStage::Dispatch),
                }),
                _ = tokio::time::sleep_until(deadline) => Err(timeout()),
                result = async {
                    if Instant::now() >= deadline {
                        return Err(timeout());
                    }
                    work.await
                } => result,
            }
        })
        .await;
        if let Err(error) = &result {
            self.note_diagnostic_failure(error);
        }
        result
    }
}

use crate::internal::{limits, validate};

/// A positive duration within the supported operation deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NonZeroTimeout(Duration);

impl NonZeroTimeout {
    /// Accept a positive duration of at most one day.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the duration is zero or exceeds one day.
    pub fn new(duration: Duration) -> Result<Self> {
        validate::timeout(duration).map_err(|failure| {
            super::out_of_range(
                failure,
                crate::error::context!("NonZeroTimeout::new", Validate, Some("duration")),
            )
        })?;
        Ok(Self(duration))
    }
    /// Validate a timeout in whole seconds.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the duration is zero or exceeds one day.
    pub fn from_secs(seconds: u64) -> Result<Self> {
        let duration = Duration::from_secs(seconds);
        validate::timeout(duration).map_err(|failure| {
            super::out_of_range(
                failure,
                crate::error::context!("NonZeroTimeout::from_secs", Validate, Some("seconds")),
            )
        })?;
        Ok(Self(duration))
    }
    /// Return the validated duration.
    pub fn as_duration(self) -> Duration {
        self.0
    }
}

/// A positive byte quota for an operation such as a file transfer. Use
/// [`ResponseLimit`] to cap a buffered reply instead.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ByteLimit(u64);

impl ByteLimit {
    /// Require a positive byte count.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the byte count is zero.
    pub fn new(bytes: u64) -> Result<Self> {
        validate::byte_limit(bytes).map_err(|failure| {
            super::out_of_range(
                failure,
                crate::error::context!("ByteLimit::new", Validate, Some("bytes")),
            )
        })?;
        Ok(Self(bytes))
    }
    /// Return the quota in bytes, without converting to blocks or rounding.
    pub fn get(self) -> u64 {
        self.0
    }
}

/// Maximum bytes to buffer for one response, from 1 byte through 32 MiB.
/// The default is 1 MiB. This setting does not reserve a buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResponseLimit(usize);

impl ResponseLimit {
    /// The default one MiB response ceiling.
    pub const DEFAULT: Self = Self(limits::DEFAULT_RESPONSE_LIMIT_BYTES);
    /// Validate the buffered response byte ceiling.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for zero or `LimitExceeded` above 32 MiB.
    pub fn new(bytes: usize) -> Result<Self> {
        validate::response_limit(bytes).map_err(|failure| {
            super::bounded_input(
                failure,
                crate::LimitResource::ResponseBodyBytes,
                crate::InputIssue::OutOfRange,
                crate::error::context!("ResponseLimit::new", Validate, Some("bytes")),
            )
        })?;
        Ok(Self(bytes))
    }
    /// Return the response ceiling in bytes.
    pub fn get(self) -> usize {
        self.0
    }
}

impl Default for ResponseLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[test]
fn time_and_byte_limits_enforce_inclusive_boundaries() {
    let max = Duration::from_secs(limits::MAX_TIMEOUT_SECS);
    assert_eq!(
        NonZeroTimeout::from_secs(max.as_secs())
            .unwrap()
            .as_duration(),
        max
    );
    assert!(NonZeroTimeout::new(Duration::from_nanos(1)).is_ok());
    assert!(NonZeroTimeout::from_secs(0).is_err());
    assert!(NonZeroTimeout::new(max + Duration::from_nanos(1)).is_err());
    assert_eq!(ByteLimit::new(u64::MAX).unwrap().get(), u64::MAX);
    assert!(ByteLimit::new(0).is_err());
    assert_eq!(ResponseLimit::default().get(), 1024 * 1024);
    assert!(ResponseLimit::new(0).is_err());
    assert!(ResponseLimit::new(1).is_ok());
    assert!(ResponseLimit::new(limits::MAX_RESPONSE_LIMIT_BYTES).is_ok());
    assert!(ResponseLimit::new(limits::MAX_RESPONSE_LIMIT_BYTES + 1).is_err());
}

#[cfg(test)]
mod diagnostics_tests {
    use super::*;
    use crate::{
        OperationDiagnosticCause, OperationDiagnosticEventKind, OperationDiagnosticWrite,
        OperationDiagnostics, ResponseDiagnostic,
    };

    #[tokio::test]
    async fn retains_first_failure_and_last_verified_read_when_trace_overflows() -> Result<()> {
        let trace = OperationDiagnostics::new();
        let secrets = [
            "synthetic-api-key",
            "synthetic-password",
            "synthetic-cookie",
            "synthetic-share-code",
            "/private/synthetic-absolute-path",
            "synthetic-file-contents",
        ];
        let context =
            OperationOptions::new(crate::NonZeroTimeout::new(Duration::from_secs(5)).unwrap())
                .with_diagnostics(trace.clone())
                .start()?;
        context.phase(OperationPhase::Checking);
        let failure: Result<()> = context
            .wait(context.deadline, "diagnostic unit", async {
                Err(Error::LicenseRequired {
                    code: 3000,
                    response: ResponseDiagnostic::new(200, secrets.join(" ").into_bytes()),
                    context: crate::error::context!("ResponseLimit::get", Receive),
                })
            })
            .await;
        assert!(failure.is_err());
        context.note_verified_read();
        for _ in 0..300 {
            context.note_diagnostic_write(OperationDiagnosticWrite::Management);
        }
        context.finish_diagnostics(OperationCompletion::Unconfirmed);
        let snapshot = trace.snapshot();
        let first = snapshot.first_failure.expect("first failure missing");
        let last_read = snapshot.last_verified_read.expect("verified read missing");
        assert!(snapshot.events.iter().any(|event| event.sequence == first
            && event.kind
                == OperationDiagnosticEventKind::Failure(OperationDiagnosticCause::License {
                    code: 3000
                })));
        assert!(snapshot
            .events
            .iter()
            .any(|event| event.sequence == last_read
                && event.kind == OperationDiagnosticEventKind::VerifiedRead));
        assert_eq!(snapshot.writes[&OperationDiagnosticWrite::Management], 300);
        assert_eq!(snapshot.completion, Some(OperationCompletion::Unconfirmed));
        assert_eq!(snapshot.events.len(), 32);
        assert!(snapshot.omitted_events > 0);
        let encoded = snapshot.encode()?;
        assert!(encoded.len() <= 16 * 1024);
        let json: serde_json::Value =
            serde_json::from_slice(&encoded).expect("valid bounded report");
        assert_eq!(json["schema"], 1);
        let event = snapshot.events.last().expect("final diagnostic event");
        assert!(serde_json::to_vec(&vec![event; 300]).unwrap().len() > 16 * 1024);
        for secret in secrets {
            assert!(!String::from_utf8_lossy(&encoded).contains(secret));
            assert!(!format!("{trace:?} {snapshot:?}").contains(secret));
        }
        println!(
            "section31 diagnostic overflow events={} omitted={} writes={} export_bytes={} first_failure={first} final_read={last_read}",
            snapshot.events.len(), snapshot.omitted_events,
            snapshot.writes[&OperationDiagnosticWrite::Management], encoded.len()
        );
        Ok(())
    }
}
