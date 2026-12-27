//! Explicit graceful shutdown and separately chosen exact-tree termination.

use std::time::{Duration, Instant};
use std::{
    fmt,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex as EvidenceMutex,
    },
};

use tokio::sync::{mpsc, watch, Mutex, OwnedMutexGuard};

use super::{
    restart::normal_stop, ManagedControlGeneration, ManagedExit, ManagedExitObservation,
    ManagedExitObservationOutcome, ManagedInstance, ProgramTransition,
};
use crate::{
    operation_diagnostics::DiagnosticRun,
    operation_options::{remaining_until, OperationContext},
    operation_summary::access_refused,
    Error, OperationCompletion, OperationDiagnosticEventKind, OperationDiagnosticWrite,
    OperationNextStep, OperationObservation, OperationOptions, OperationPhase, OperationSummary,
    Result,
};

const CONFIRM_EXIT: &str = "confirm the original instance has stopped";
const SHUTDOWN: &str = crate::error::GRACEFUL_SHUTDOWN_OPERATION;

/// The normal shutdown result and any later observation of the same owner.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct ManagedShutdownReport {
    /// The exact original owned generation.
    pub generation: ManagedControlGeneration,
    /// The time allocated to the first shutdown wait.
    pub initial_limit: Duration,
    /// The request and response facts available when the operation returned.
    pub request: crate::ManagementWriteEvidence,
    /// The first result, retaining the actual timeout or request cause.
    pub original: Result<ManagedExit>,
    /// A later, read-only observation when the first result was uncertain.
    pub later: Option<Result<ManagedExitObservation>>,
}

/// What an owned stop or restart established about the process and state.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct ManagedLifecycleEffect<'a> {
    /// Verified exit facts for the original process tree, when available.
    pub exit: Option<&'a ManagedExit>,
    /// A separate read-only exit observation after the initial wait.
    pub exit_observation: Option<&'a ManagedExitObservation>,
    /// Whether a restart reached the new startup phase.
    pub startup_attempted: bool,
    /// Both program identities and verified new readiness after a restart.
    pub transition: Option<&'a ProgramTransition>,
}

impl ManagedShutdownReport {
    /// Return the first or later confirmed exit, including actual exit code,
    /// state release and whether a force operation was observed.
    pub fn confirmed_exit(&self) -> Option<&ManagedExit> {
        if let Ok(exit) = &self.original {
            return Some(exit);
        }
        match &self.later {
            Some(Ok(ManagedExitObservation {
                outcome: ManagedExitObservationOutcome::Exited(exit),
                ..
            })) => Some(exit),
            _ => None,
        }
    }

    /// Read the original shutdown request and the available exact exit evidence.
    pub fn operation_summary(&self) -> OperationSummary<'_, ManagedLifecycleEffect<'_>> {
        let exit = self.confirmed_exit();
        let original_error = self.original.as_ref().err();
        let (completion, next_step) = match exit {
            Some(exit) if normal_stop(exit) => {
                (OperationCompletion::Completed, OperationNextStep::Done)
            }
            Some(exit) if exit.tree_stopped => (
                OperationCompletion::PartiallyCompleted,
                OperationNextStep::ReviewBeforeNewOperation,
            ),
            _ if self.request.response_complete && original_error.is_some_and(access_refused) => (
                OperationCompletion::GoalNotMet,
                OperationNextStep::CheckWriteAccess,
            ),
            None if !self.request.dispatched => (
                OperationCompletion::GoalNotMet,
                OperationNextStep::ObserveOriginal,
            ),
            _ => (
                OperationCompletion::Unconfirmed,
                OperationNextStep::ObserveOriginal,
            ),
        };
        let later = self.later.as_ref().map(Result::as_ref);
        OperationSummary {
            dispatch: self.request.into(),
            reply: self.request.into(),
            completion,
            observation: if exit.is_some() {
                OperationObservation::OriginalOperation
            } else {
                OperationObservation::Unverified
            },
            effect: ManagedLifecycleEffect {
                exit,
                exit_observation: later.and_then(std::result::Result::ok),
                startup_attempted: false,
                transition: None,
            },
            original_error,
            observation_error: later.and_then(std::result::Result::err),
            persistence_error: None,
            next_step,
        }
    }
}

impl fmt::Display for ManagedShutdownReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(exit) = self.confirmed_exit() {
            return f.write_str(if normal_stop(exit) {
                "The original VerySync instance stopped and released its state."
            } else if exit.tree_stopped && exit.state_released {
                "The original VerySync process tree exited without a normal shutdown. Check the saved state before starting it again."
            } else if exit.tree_stopped {
                "The original process tree stopped. State release is still unconfirmed. Check that state before reusing it."
            } else {
                "The original process exited. Check whether any of its processes are still running before reusing its state."
            });
        }
        if !self.request.dispatched {
            return f.write_str("The wait ended before submitting a shutdown request. Check the original instance before taking further action.");
        }
        if self.request.response_complete
            && self
                .request
                .status
                .is_some_and(|status| matches!(status, 401 | 403))
        {
            return f.write_str("VerySync declined shutdown. Verify the credentials and management permissions for the original instance.");
        }
        f.write_str("The original instance's exit could not be confirmed. Check that instance before sending another shutdown request.")
    }
}

#[derive(Clone)]
pub(crate) struct ShutdownRequestTracking {
    wire: Arc<EvidenceMutex<crate::ManagementWriteEvidence>>,
    cancel: Option<watch::Receiver<bool>>,
    progress: Option<mpsc::Sender<OperationPhase>>,
    diagnostics: Option<DiagnosticRun>,
}

impl ShutdownRequestTracking {
    fn new(context: &OperationContext) -> Self {
        Self {
            wire: Arc::default(),
            cancel: context.cancelled_on(),
            progress: context.progress_sender(),
            diagnostics: context.diagnostic_run(),
        }
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.cancel.as_ref().is_some_and(|signal| *signal.borrow())
    }

    fn update(&self, action: impl FnOnce(&mut crate::ManagementWriteEvidence)) {
        let mut evidence = self.wire.lock().unwrap_or_else(|error| error.into_inner());
        action(&mut evidence);
    }

    pub(crate) fn dispatched(&self) {
        self.update(|evidence| evidence.dispatched = true);
        if let Some(trace) = &self.diagnostics {
            trace.record(OperationDiagnosticEventKind::Phase(
                OperationPhase::Submitting,
            ));
            trace.record(OperationDiagnosticEventKind::Write(
                OperationDiagnosticWrite::NormalShutdown,
            ));
        }
        if let Some(progress) = &self.progress {
            let _ = progress.try_send(OperationPhase::Submitting);
        }
    }

    pub(crate) fn response(&self, status: u16, complete: bool) {
        self.update(|evidence| {
            evidence.status = Some(status);
            evidence.response_complete = complete;
        });
        if let Some(trace) = &self.diagnostics {
            trace.record(OperationDiagnosticEventKind::Response { status, complete });
        }
    }

    fn evidence(&self) -> crate::ManagementWriteEvidence {
        *self.wire.lock().unwrap_or_else(|error| error.into_inner())
    }
}

/// Serializes an admitted shutdown request with the release of one owner's
/// state lease. An earlier client write can delay admission, but cannot delay
/// retirement of a request that has not yet reached this gate.
#[derive(Default)]
pub(crate) struct ShutdownAdmission {
    retired: AtomicBool,
    // Shared by all observers of this generation, including repeated waits.
    cleanup_failure: std::sync::OnceLock<(&'static str, std::io::Error)>,
    caller_deadline: EvidenceMutex<Option<Instant>>,
    dispatch: Arc<Mutex<()>>,
}

impl ShutdownAdmission {
    pub(super) fn record_cleanup_failure(&self, error: Error) {
        if let Error::LocalIo {
            operation, source, ..
        } = error
        {
            self.cleanup_failure.get_or_init(|| (operation, source));
        }
    }

    pub(super) fn cleanup_error(&self) -> Option<Error> {
        let (operation, source) = self.cleanup_failure.get()?;
        let source = source
            .raw_os_error()
            .map_or_else(|| source.kind().into(), std::io::Error::from_raw_os_error);
        Some(Error::local_io(
            operation,
            source,
            crate::error::context!("ManagedInstance::wait_for_exit", Dispatch),
        ))
    }

    pub(super) fn extend_cleanup(&self, deadline: tokio::time::Instant) {
        let mut caller = self
            .caller_deadline
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *caller = (*caller).max(Some(deadline.into_std()));
    }

    pub(super) fn cleanup_deadline(&self, now: Instant) -> Instant {
        let floor = now + Duration::from_secs(5);
        let caller = self
            .caller_deadline
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        caller.map_or(floor, |deadline| deadline.max(floor))
    }

    pub(crate) async fn admit(&self) -> Option<OwnedMutexGuard<()>> {
        let guard = Arc::clone(&self.dispatch).lock_owned().await;
        (!self.is_retired()).then_some(guard)
    }

    pub(crate) fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    pub(super) fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }

    /// Called on the blocking owner thread, before dropping the state lease.
    pub(super) fn wait_for_dispatch(&self) {
        drop(self.dispatch.blocking_lock());
    }
}

pub(super) fn deadline(timeout: crate::NonZeroTimeout) -> Result<tokio::time::Instant> {
    crate::error::require_runtime(crate::error::context!(
        "ManagedInstance::shutdown",
        Preflight
    ))?;
    Instant::now()
        .checked_add(timeout.as_duration())
        .map(tokio::time::Instant::from_std)
        .ok_or(Error::InvalidInput {
            reason: "owned lifecycle deadline is not representable",
            issue: crate::InputIssue::OutOfRange,
            context: crate::error::context!("ManagedInstance::force_stop", Validate),
        })
}

impl ManagedInstance {
    async fn graceful_shutdown(
        &self,
        deadline: tokio::time::Instant,
        tracking: Option<ShutdownRequestTracking>,
    ) -> Result<ManagedExit> {
        tokio::select! {
            biased;
            report = self.observe_exit() => report,
            requested = self.client().request_owned_shutdown(
                Arc::clone(&self.shutdown_admission),
                deadline,
                tracking,
            ) => {
                requested?;
                self.observe_exit().await
            }
        }
    }

    /// Ask the original owned generation to shut down once and verify its exit.
    /// The first wait uses at most ten seconds or half of the total time,
    /// whichever is shorter. If its result is uncertain, the remaining time
    /// goes to passive observation of this same owner. The report distinguishes
    /// the request, actual exit, and release of the private state.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the operation deadline cannot be established. Inspect
    /// `Ok(report)` for the shutdown result, process exit and state release.
    pub async fn shutdown(&mut self, options: OperationOptions) -> Result<ManagedShutdownReport> {
        crate::error::at_entry!("ManagedInstance::shutdown", async move {
            let context = options.start()?;
            let report = Box::pin(self.shutdown_before(&context, context.deadline)).await;
            context.finish_diagnostics(report.operation_summary().completion);
            context.phase(OperationPhase::Finished);
            Ok(report)
        })
        .await
    }

    pub(super) async fn shutdown_before(
        &self,
        context: &OperationContext,
        deadline: tokio::time::Instant,
    ) -> ManagedShutdownReport {
        self.shutdown_admission.extend_cleanup(deadline);
        let generation = self.control_generation();
        let initial_limit =
            (deadline.duration_since(context.started) / 2).min(Duration::from_secs(10));
        let initial = context.started + initial_limit;
        let tracking = ShutdownRequestTracking::new(context);
        let original = context
            .wait(initial, SHUTDOWN, async {
                context.phase(OperationPhase::Checking);
                self.graceful_shutdown(initial, Some(tracking.clone()))
                    .await
            })
            .await;
        let later = if matches!(
            original,
            Err(Error::Timeout { .. } | Error::MutationOutcomeUnknown { .. })
        ) {
            Some(
                context
                    .wait(deadline, CONFIRM_EXIT, async {
                        context.phase(OperationPhase::Verifying);
                        self.observe_control_exit(
                            &generation,
                            crate::NonZeroTimeout::new(remaining_until(deadline, CONFIRM_EXIT)?)?,
                        )
                        .await
                    })
                    .await,
            )
        } else {
            None
        };
        let report = ManagedShutdownReport {
            generation,
            initial_limit,
            request: tracking.evidence(),
            original,
            later,
        };
        if report.confirmed_exit().is_some() {
            context.note_verified_read();
        }
        report
    }

    /// Explicitly terminate only this owner's native process group/Job and wait.
    ///
    /// This sends no API request and can interrupt in-progress work. It is never
    /// selected automatically by shutdown on failure/timeout. The returned exit
    /// confirms actual containment exit and state-lease release; `forced` records
    /// whether the owner thread actually requested termination. An already exited
    /// program returns its existing observation. Cancelling this wait does not
    /// undo an already delivered termination request.
    ///
    /// # Errors
    ///
    /// Returns `Timeout` if termination cannot be confirmed in time. Check the process and state
    /// lock before another start.
    pub async fn force_stop(&mut self, timeout: crate::NonZeroTimeout) -> Result<ManagedExit> {
        crate::error::at_entry!("ManagedInstance::force_stop", async move {
            let deadline = deadline(timeout)?;
            self.shutdown_admission.extend_cleanup(deadline);
            let forced = async {
                if self.exit_snapshot().is_none() {
                    // A closed control channel can mean that normal exit won
                    // the race. The exit observer distinguishes this from loss.
                    let _ = self.request_force_cleanup();
                }
                self.observe_exit().await
            };
            tokio::time::timeout_at(deadline, forced)
                .await
                .map_err(|_| Error::Timeout {
                    operation: "confirm explicit owned termination",
                    source: None,
                    context: crate::error::context!("ManagedInstance::force_stop", Receive),
                })?
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn elapsed_observation_is_a_timeout_but_zero_input_is_invalid() {
        assert!(matches!(
            remaining_until(tokio::time::Instant::now(), CONFIRM_EXIT),
            Err(Error::Timeout { .. })
        ));
        assert!(matches!(
            crate::NonZeroTimeout::new(Duration::ZERO),
            Err(Error::InvalidInput { .. })
        ));
    }

    #[test]
    fn cleanup_uses_the_longest_caller_deadline_with_a_five_second_floor() {
        let admission = ShutdownAdmission::default();
        let now = Instant::now();
        let long = now + Duration::from_secs(24);
        let short = now + Duration::from_secs(1);
        admission.extend_cleanup(short.into());
        assert_eq!(
            admission.cleanup_deadline(now),
            now + Duration::from_secs(5)
        );
        admission.extend_cleanup(long.into());
        admission.extend_cleanup(short.into());
        assert_eq!(admission.cleanup_deadline(now), long);
    }

    #[tokio::test]
    async fn owned_shutdown_retirement_drains_admitted_work_and_refuses_new_work() {
        let admission = Arc::new(ShutdownAdmission::default());
        let admitted = admission
            .admit()
            .await
            .expect("active owner admits its write");
        let (retired, see_retired) = tokio::sync::oneshot::channel();
        let (released, mut see_release) = tokio::sync::oneshot::channel();
        let retiring = Arc::clone(&admission);
        let owner = std::thread::spawn(move || {
            retiring.retire();
            retired.send(()).unwrap();
            retiring.wait_for_dispatch();
            released.send(()).unwrap();
        });
        see_retired.await.unwrap();
        assert_eq!(
            see_release.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        );
        drop(admitted);
        see_release.await.unwrap();
        owner.join().unwrap();
        assert!(admission.admit().await.is_none());
    }
}
