//! Verified owned exit followed by authenticated startup of the same state.

use std::fmt;

use super::{
    bootstrap::RestartOrigin, ManagedExit, ManagedInstance, ManagedLifecycleEffect,
    ManagedShutdownReport,
};
use crate::{
    Error, LocalProgram, OperationCompletion, OperationNextStep, OperationOptions, OperationPhase,
    OperationSummary, ProgramInfo, Result,
};

const START: &str = "start the selected owned program";

/// Actual owned exit and newly authenticated executable metadata.
/// This is not a database rollback or a file-backup receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProgramTransition {
    /// The executable of the previous ready generation.
    pub previous_program: ProgramInfo,
    /// Confirmed exit and containment cleanup before the new core starts.
    pub previous_exit: ManagedExit,
    /// The executable of the newly authenticated generation.
    pub current_program: ProgramInfo,
}

/// Verified shutdown of the original owner and readiness of the selected program.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct ManagedRestartReport {
    /// Original shutdown request and any later evidence of this tree's exit.
    pub shutdown: ManagedShutdownReport,
    /// The selected startup was requested. Inspect the transition for readiness.
    pub startup_attempted: bool,
    /// Observed authenticated process transition, when the new owner is ready.
    pub transition: Option<ProgramTransition>,
    /// A startup failure, timeout or cancellation, when available.
    pub startup_error: Option<Error>,
}

impl ManagedRestartReport {
    /// Summarize the shutdown and new readiness goal.
    pub fn completion(&self) -> OperationCompletion {
        if self.transition.is_some() {
            return OperationCompletion::Completed;
        }
        match self.shutdown.confirmed_exit() {
            Some(_)
                if admits_restart_exit(&self.shutdown).is_some()
                    || self.startup_attempted
                    || self.startup_error.is_some() =>
            {
                OperationCompletion::PartiallyCompleted
            }
            Some(_) => OperationCompletion::GoalNotMet,
            None if !self.shutdown.request.dispatched => OperationCompletion::GoalNotMet,
            None => OperationCompletion::Unconfirmed,
        }
    }

    /// Read the original shutdown, its exit evidence and whether the new owner is ready.
    pub fn operation_summary(&self) -> OperationSummary<'_, ManagedLifecycleEffect<'_>> {
        let mut summary = self.shutdown.operation_summary();
        summary.completion = self.completion();
        summary.effect.startup_attempted = self.startup_attempted;
        summary.effect.transition = self.transition.as_ref();
        if self.transition.is_some() {
            summary.next_step = OperationNextStep::Done;
        } else if summary.completion == OperationCompletion::PartiallyCompleted {
            summary.observation_error = self.startup_error.as_ref();
            summary.next_step =
                if matches!(self.startup_error, Some(Error::IdentityMismatch { .. })) {
                    OperationNextStep::VerifyTarget
                } else {
                    OperationNextStep::ReadCurrentState
                };
        } else if self.shutdown.confirmed_exit().is_some()
            || summary.next_step == OperationNextStep::Done
        {
            summary.next_step = OperationNextStep::ReviewBeforeNewOperation;
        }
        summary
    }
}

impl fmt::Display for ManagedRestartReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.completion() {
            OperationCompletion::Completed =>
                f.write_str("VerySync restarted on the original state and is ready."),
            OperationCompletion::PartiallyCompleted => {
                f.write_str("The original instance stopped. The selected program could not be confirmed ready.")?;
                if let Some(source) = &self.startup_error {
                    write!(f, " {source}")?;
                }
                Ok(())
            }
            _ if self.shutdown.confirmed_exit().is_some() =>
                f.write_str("The original instance exited without a confirmed normal shutdown. Check its exit result before starting it again."),
            _ => fmt::Display::fmt(&self.shutdown, f),
        }
    }
}

impl ManagedInstance {
    /// Pass None to reuse the selected program or Some to select a local replacement.
    /// Normally stop the original generation and start the selected local
    /// program on the same state. The tree must stop unforced and release the state.
    /// A shutdown dispatched here requires exit zero. An already observed
    /// restart or upgrade exit (3 or 4) also permits authenticated startup.
    /// A failed startup retains the new program as the selected program and the original exit in the report.
    ///
    /// After cancellation, wait for cleanup before retrying the same program.
    /// A pending generation must match this owner, selected path and digest.
    /// After a stopped CLI replacement, supply the reconciled executable with
    /// its new expected digest. There is no automatic rollback or force stop.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the operation deadline cannot be established. Inspect
    /// `Ok(report)` for the shutdown result, process exit and state release. Check startup
    /// separately before using the replacement.
    pub async fn restart(
        &mut self,
        program: Option<LocalProgram>,
        options: OperationOptions,
    ) -> Result<ManagedRestartReport> {
        crate::error::at_entry!("ManagedInstance::restart", async move {
            let program = program.unwrap_or_else(|| self.options.program.clone());
            let context = options.start()?;
            let stop_deadline = context.started
                + context
                    .deadline
                    .duration_since(context.started)
                    .mul_f64(2.0 / 3.0);
            let shutdown = Box::pin(self.shutdown_before(&context, stop_deadline)).await;
            let mut report = ManagedRestartReport {
                shutdown,
                startup_attempted: false,
                transition: None,
                startup_error: None,
            };
            if let Some(exit) = admits_restart_exit(&report.shutdown) {
                let startup = context
                    .wait(context.deadline, START, async {
                        context.phase(OperationPhase::Starting);
                        report.startup_attempted = true;
                        let origin = self.restart_origin(normal_stop(exit));
                        Box::pin(self.start_on_stopped_state(
                            program,
                            exit.clone(),
                            context.deadline,
                            origin,
                        ))
                        .await
                    })
                    .await;
                match startup {
                    Ok(transition) => report.transition = Some(transition),
                    Err(source) => report.startup_error = Some(source),
                }
            }
            context.finish_diagnostics(report.completion());
            context.phase(OperationPhase::Finished);
            Ok(report)
        })
        .await
    }

    pub(super) fn restart_origin(&self, clean_stop_required: bool) -> RestartOrigin {
        RestartOrigin {
            pending: self.pending_startup.clone(),
            cli_program: self.cli_program.clone(),
            generation: self.generation,
            program_sha256: self.program_info().sha256,
            device_id: self.client().instance().device_id.clone(),
            clean_stop_required,
        }
    }

    pub(super) async fn start_on_stopped_state(
        &mut self,
        program: LocalProgram,
        previous_exit: ManagedExit,
        deadline: tokio::time::Instant,
        origin: RestartOrigin,
    ) -> Result<ProgramTransition> {
        let previous_program = self.program_info().clone();
        self.options.program = program;
        self.state_ready_for_backup = false;
        if tokio::time::Instant::now() >= deadline {
            return Err(restart_timeout());
        }
        let workflow_deadline = Some(deadline.into_std());
        let next = Self::start_bound(self.options.clone(), Some(origin), workflow_deadline).await?;
        let current_program = next.program_info().clone();
        *self = next;
        Ok(ProgramTransition {
            previous_program,
            previous_exit,
            current_program,
        })
    }
}

fn admits_restart_exit(shutdown: &ManagedShutdownReport) -> Option<&ManagedExit> {
    shutdown.confirmed_exit().filter(|exit| {
        normal_stop(exit)
            || (!shutdown.request.dispatched
                && !exit.forced
                && exit.tree_stopped
                && exit.state_released
                && matches!(exit.code, Some(3 | 4)))
    })
}

pub(super) fn normal_stop(exit: &ManagedExit) -> bool {
    exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0)
}

fn restart_timeout() -> Error {
    Error::Timeout {
        operation: "restart owned program",
        source: None,
        context: crate::error::context!("ManagedInstance::restart", Receive),
    }
}
