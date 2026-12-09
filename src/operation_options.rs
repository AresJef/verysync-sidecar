use std::{
    collections::{HashMap, VecDeque},
    fmt,
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use tokio::{
    sync::{mpsc, watch},
    time::Instant,
};

use crate::{
    operation_diagnostics::DiagnosticRun, DeviceId, DownloadStagingToken, Error,
    LocalSyncRunReceipt, OperationDiagnosticCause, OperationDiagnosticEventKind,
    OperationDiagnosticWrite, OperationDiagnostics, Result, UpgradeCheckpoint,
};

type SaveUpgrade =
    dyn Fn(UpgradeCheckpoint) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>> + Send + Sync;
type SaveLocalSync = dyn Fn(LocalSyncRunReceipt) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>>
    + Send
    + Sync;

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
    /// The selected device has spent its shared allowance in this application process.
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

#[derive(Default)]
pub(crate) struct ReadRetryBudget(Mutex<VecDeque<Instant>>);

impl ReadRetryBudget {
    const WINDOW: Duration = Duration::from_secs(1);

    pub(crate) fn for_device(id: &DeviceId) -> Arc<Self> {
        static BUDGETS: OnceLock<Mutex<HashMap<DeviceId, Arc<ReadRetryBudget>>>> = OnceLock::new();
        let budgets = BUDGETS.get_or_init(Mutex::default);
        let mut budgets = budgets.lock().unwrap_or_else(|error| error.into_inner());
        let now = Instant::now();
        // Keep short-lived reservations across independently opened handles.
        // Retire inactive entries after the same rolling window.
        budgets.retain(|_, budget| {
            Arc::strong_count(budget) > 1
                || budget
                    .0
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .back()
                    .is_some_and(|used| now.duration_since(*used) < Self::WINDOW)
        });
        Arc::clone(budgets.entry(id.clone()).or_default())
    }

    pub(crate) fn take(&self) -> bool {
        const LIMIT: usize = 4;
        let mut recent = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let now = Instant::now();
        while recent
            .front()
            .is_some_and(|oldest| now.duration_since(*oldest) >= Self::WINDOW)
        {
            recent.pop_front();
        }
        if recent.len() >= LIMIT {
            return false;
        }
        recent.push_back(now);
        true
    }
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
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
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
    /// Store the two stages in separate slots keyed by the operation ID. A
    /// pre-upload save failure prevents dispatch. If its future is cancelled,
    /// the application may still finish an already started storage write.
    /// Separate slots prevent that late write from overwriting the returned
    /// request state. Keep the callback asynchronous and independent of the
    /// instance's mutation lock. Storage receives evidence, not ownership or
    /// credentials.
    pub fn save_upgrade_checkpoints<Save, Saved>(mut self, save: Save) -> Self
    where
        Save: Fn(UpgradeCheckpoint) -> Saved + Send + Sync + 'static,
        Saved: Future<Output = io::Result<()>> + Send + 'static,
    {
        self.save_upgrade = Some(Arc::new(move |checkpoint| Box::pin(save(checkpoint))));
        self
    }

    /// Save the exact Local Sync run receipt as soon as its reply is validated.
    ///
    /// The callback is invoked at most once. A request with a missing reply
    /// has no exact run receipt to save. Receipt storage and result reads share
    /// the original deadline and can proceed together. If saving fails, the
    /// report still contains the original receipt and any verified results.
    /// Reopening this receipt provides evidence for read-only observation.
    pub fn save_local_sync_receipt<Save, Saved>(mut self, save: Save) -> Self
    where
        Save: Fn(LocalSyncRunReceipt) -> Saved + Send + Sync + 'static,
        Saved: Future<Output = io::Result<()>> + Send + 'static,
    {
        self.save_local_sync = Some(Arc::new(move |receipt| Box::pin(save(receipt))));
        self
    }

    /// Capture bounded, redacted diagnostics for one operation.
    /// The capture stays in memory and leaves application logging to the caller.
    pub fn with_diagnostics(mut self, diagnostics: OperationDiagnostics) -> Self {
        self.diagnostics = Some(diagnostics);
        self
    }

    pub(crate) fn start(self) -> Result<OperationContext> {
        tokio::runtime::Handle::try_current().map_err(|_| Error::InvalidConfiguration {
            reason: "business operations require a Tokio runtime with I/O and timers",
        })?;
        let started = Instant::now();
        let deadline = started
            .checked_add(self.timeout)
            .filter(|_| !self.timeout.is_zero())
            .ok_or(Error::InvalidConfiguration {
                reason: "the operation deadline must be positive and representable",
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
                save(make_checkpoint())
                    .await
                    .map_err(|source| Error::LocalIo {
                        operation: SAVE,
                        source,
                    })
            })
            .await?;
        }
        Ok(())
    }

    pub(crate) async fn save_local_sync(&self, receipt: &LocalSyncRunReceipt) -> Result<()> {
        const SAVE: &str = "save the private Local Sync run receipt";
        if let Some(save) = &self.options.save_local_sync {
            self.wait(self.deadline, SAVE, async {
                save(receipt.clone())
                    .await
                    .map_err(|source| Error::LocalIo {
                        operation: SAVE,
                        source,
                    })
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
        let result = tokio::select! {
            biased;
            _ = cancelled => Err(Error::OperationWaitCancelled { operation }),
            _ = tokio::time::sleep_until(deadline) => Err(Error::Timeout { operation }),
            result = async {
                if Instant::now() >= deadline {
                    return Err(Error::Timeout { operation });
                }
                work.await
            } => result,
        };
        if let Err(error) = &result {
            self.note_diagnostic_failure(error);
        }
        result
    }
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
        let context = OperationOptions::new(Duration::from_secs(5))
            .with_diagnostics(trace.clone())
            .start()?;
        context.phase(OperationPhase::Checking);
        let failure: Result<()> = context
            .wait(context.deadline, "diagnostic unit", async {
                Err(Error::LicenseRequired {
                    code: 3000,
                    response: ResponseDiagnostic::new(200, secrets.join(" ").into_bytes()),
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
