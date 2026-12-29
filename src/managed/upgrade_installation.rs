//! Verify the effect of one fixed archive upload on its original owned program.

use std::{fmt, path::PathBuf, time::Duration};

use tokio::time::Instant;

use super::{
    ManagedExit, ManagedInstance, ProgramTransition, UpgradeProgramMatch, UpgradeProgramObservation,
};
use crate::{
    client::retry_delay,
    operation_options::{remaining_until, OperationContext},
    operation_summary::access_refused,
    upgrade_receipt::UpgradeAttempt,
    Client, Error, OfficialProgram, OperationCompletion, OperationNextStep, OperationObservation,
    OperationOptions, OperationPhase, OperationSummary, ReadRetryDecision, Result, UpgradeAction,
    UpgradeCheckpoint, UpgradeDispatch, UpgradeOperationResult, UpgradeOutcome,
};

const CHECK: &str = "check the running VerySync program before installation";
const UPLOAD: &str = "upload fixed kernel upgrade";
const VERIFY: &str = "verify the selected program after installation";
const START: &str = "start and authenticate the installed VerySync program";

/// What the SDK can establish about the caller's selected program on disk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum KernelInstallationOutcome {
    /// The trusted file already matched the target; no installation was submitted.
    AlreadyInstalled,
    /// The original writer exited and the file matches the target digest.
    Installed,
    /// The original writer exited and the file still matches the previous digest.
    PreviousProgramRemains,
    /// Preconditions failed or the native engine explicitly rejected the request.
    NotInstalled,
    /// The original operation or subsequent disk state could not be confirmed.
    Unconfirmed,
}

impl fmt::Display for KernelInstallationOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AlreadyInstalled => "The target version was already installed. No new installation was submitted.",
            Self::Installed => "The target version is installed on disk.",
            Self::PreviousProgramRemains => "The upgrade did not reach the target version. The program file still matches the previous version.",
            Self::NotInstalled => "The installation did not complete. Check the request result before trying again.",
            Self::Unconfirmed => "The installed version could not be confirmed. Check the original instance and program file before sending another installation request.",
        })
    }
}

/// The original upload result and any later read-only facts about this owner.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct KernelInstallationReport {
    /// The business result on disk; readiness is a separate claim.
    pub outcome: KernelInstallationOutcome,
    /// The original request, response boundary and cause, including preflight failures.
    pub installation: UpgradeOperationResult<()>,
    /// Number of logical admission reads started. Each can read version and identity.
    pub admission_attempts: u8,
    /// The cause that triggered an additional admission read, if applicable.
    pub first_admission_failure: Option<Error>,
    /// Whether another admission read was permitted after a first failure.
    pub admission_retry: Option<ReadRetryDecision>,
    /// Confirmed original process-tree exit and release before disk inspection.
    pub original_exit: Option<ManagedExit>,
    /// The verified program comparison, or a reason it could not be made.
    pub disk: Option<UpgradeProgramObservation>,
    /// A wait or inspection error before a disk report could be produced.
    pub verification_error: Option<Error>,
    /// The request-finished checkpoint could not be saved. Its error does not
    /// change the observed effects or initiate another upload.
    pub persistence_error: Option<Error>,
}

/// Independent observations of an upgrade's executable and readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct KernelInstallationEffect {
    /// The executable comparison, including any reason it was unverified.
    pub program: Option<UpgradeProgramMatch>,
    /// Whether the original owned process had exited before the disk check.
    pub original_exit_observed: bool,
    /// Management readiness, if requested by the original entry point.
    pub readiness: Option<KernelReadinessOutcome>,
}

impl KernelInstallationReport {
    /// Summarize whether the target executable was verified on disk.
    pub fn completion(&self) -> OperationCompletion {
        match self.outcome {
            KernelInstallationOutcome::AlreadyInstalled | KernelInstallationOutcome::Installed => {
                OperationCompletion::Completed
            }
            KernelInstallationOutcome::Unconfirmed => OperationCompletion::Unconfirmed,
            _ => OperationCompletion::GoalNotMet,
        }
    }

    /// Read the recorded upload and the executable comparison separately.
    /// A verified file leaves a lost upload reply unknown.
    pub fn operation_summary(&self) -> OperationSummary<'_, KernelInstallationEffect> {
        let (dispatch, reply) = self.installation.receipt.dispatch().operation_evidence();
        let original_error = self.installation.result.as_ref().err();
        let program = if self.outcome == KernelInstallationOutcome::AlreadyInstalled {
            Some(UpgradeProgramMatch::Target)
        } else {
            self.disk.as_ref().map(|disk| disk.comparison)
        };
        let observation_error = self
            .verification_error
            .as_ref()
            .or_else(|| self.disk.as_ref().and_then(|disk| disk.source.as_ref()));
        let next_step = match self.completion() {
            OperationCompletion::Completed => OperationNextStep::Done,
            _ if original_error.is_some_and(access_refused)
                && self.installation.receipt.outcome() != UpgradeOutcome::Unknown =>
            {
                OperationNextStep::CheckWriteAccess
            }
            OperationCompletion::Unconfirmed if self.original_exit.is_none() => {
                OperationNextStep::ObserveOriginal
            }
            OperationCompletion::Unconfirmed => OperationNextStep::ReadCurrentState,
            _ => OperationNextStep::ReviewBeforeNewOperation,
        };
        OperationSummary {
            dispatch,
            reply,
            completion: self.completion(),
            observation: if matches!(
                program,
                Some(
                    UpgradeProgramMatch::Target
                        | UpgradeProgramMatch::Previous
                        | UpgradeProgramMatch::Other
                )
            ) {
                OperationObservation::CurrentState
            } else if self.original_exit.is_some() {
                OperationObservation::OriginalOperation
            } else {
                OperationObservation::Unverified
            },
            effect: KernelInstallationEffect {
                program,
                original_exit_observed: self.original_exit.is_some(),
                readiness: None,
            },
            original_error,
            observation_error,
            persistence_error: self.persistence_error.as_ref(),
            next_step,
        }
    }
}

impl fmt::Display for KernelInstallationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.outcome {
            KernelInstallationOutcome::NotInstalled => {
                match (
                    self.installation.receipt.dispatch(),
                    self.installation.result.as_ref().err(),
                ) {
                    (UpgradeDispatch::Preparing, Some(source)) => {
                        return write!(
                            f,
                            "The call ended before submitting the installation request. {source}"
                        );
                    }
                    (_, Some(Error::Authentication { .. } | Error::AccessDenied { .. })) => {
                        return f.write_str("VerySync declined the installation. Verify the credentials and management permissions for the selected instance.");
                    }
                    (_, Some(source)) => {
                        return write!(
                            f,
                            "VerySync could not install the selected version. {source}"
                        )
                    }
                    _ => {}
                }
            }
            KernelInstallationOutcome::Unconfirmed => {
                if self.original_exit.is_none()
                    && matches!(self.verification_error, Some(Error::Timeout { .. }))
                {
                    return f.write_str("The original VerySync process did not confirm its exit before the deadline. Check that instance before sending another installation request.");
                }
                if let Some(disk) = &self.disk {
                    match disk.comparison {
                        UpgradeProgramMatch::Other => return f.write_str(
                            "The program file matches neither the previous nor the selected version. Check this instance before sending another installation request."
                        ),
                        UpgradeProgramMatch::Unconfirmed(crate::UpgradeProgramUncertainty::FileUnverified) => {
                            return f.write_str("The SDK could not verify the program file. Check its location and access before making another installation decision.");
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        fmt::Display::fmt(&self.outcome, f)
    }
}

/// Whether the selected program was installed and authenticated on its state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum KernelReadinessOutcome {
    /// The same owned instance was already ready with the selected program.
    AlreadyReady,
    /// The SDK started and authenticated the selected program.
    Ready,
    /// The selected file was verified, but the SDK could not confirm readiness.
    InstalledReadinessUnconfirmed,
    /// The installation did not establish the selected program on disk.
    InstallationUnconfirmed,
}

impl fmt::Display for KernelReadinessOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AlreadyReady => "The target version is already running and ready.",
            Self::Ready => "The target version is installed and ready.",
            Self::InstalledReadinessUnconfirmed =>
                "The target version is installed. Verify that this instance started and is responding before using it.",
            Self::InstallationUnconfirmed =>
                "The target version was not confirmed on disk. Check the installation report before starting it.",
        })
    }
}

/// The disk result and the separately authorized startup of the same state.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct KernelReadinessReport {
    /// Whether the final instance was authenticated and ready.
    pub outcome: KernelReadinessOutcome,
    /// The original upload and program-file verification.
    pub installation: KernelInstallationReport,
    /// The SDK initiated startup after confirming file and owned exit.
    pub sdk_start_attempted: bool,
    /// The two owned generations when the SDK confirmed the transition.
    pub transition: Option<ProgramTransition>,
    /// The startup or readiness error, if one was observed.
    pub readiness_error: Option<Error>,
}

impl KernelReadinessReport {
    /// Summarize the installed executable and readiness together.
    pub fn completion(&self) -> OperationCompletion {
        match self.outcome {
            KernelReadinessOutcome::AlreadyReady | KernelReadinessOutcome::Ready => {
                OperationCompletion::Completed
            }
            KernelReadinessOutcome::InstalledReadinessUnconfirmed => {
                OperationCompletion::PartiallyCompleted
            }
            KernelReadinessOutcome::InstallationUnconfirmed => self.installation.completion(),
        }
    }

    /// Read the original upload, verified executable, and readiness independently.
    pub fn operation_summary(&self) -> OperationSummary<'_, KernelInstallationEffect> {
        let mut summary = self.installation.operation_summary();
        summary.completion = self.completion();
        summary.effect.readiness = Some(self.outcome);
        if self.outcome == KernelReadinessOutcome::InstalledReadinessUnconfirmed {
            summary.observation_error = self.readiness_error.as_ref();
            summary.next_step = OperationNextStep::ReadCurrentState;
        }
        summary
    }
}

impl fmt::Display for KernelReadinessReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.outcome == KernelReadinessOutcome::InstallationUnconfirmed {
            return fmt::Display::fmt(&self.installation, f);
        }
        fmt::Display::fmt(&self.outcome, f)
    }
}

enum UploadResult {
    AlreadyInstalled,
    Acknowledged,
}

impl ManagedInstance {
    /// Install the selected fixed archive on this running owner and verify the
    /// program file. This requires a dedicated, writable executable and a
    /// catalogued target for the owner's architecture. Keep the archive
    /// immutable for the call.
    ///
    /// The SDK verifies the selected version and device, submits at most one
    /// upload, and reserves time to observe the original writer's exit and
    /// compare the file, even if the response was lost. It never requests
    /// shutdown or launches a program in this flow. Native restart behavior
    /// can occur as part of the accepted upload. Inspect the report before
    /// making another installation decision.
    ///
    /// Choose a supported standard build matching the owned OS and architecture.
    /// An already matching executable can satisfy the goal without an upload.
    /// Without a checkpoint callback, save the returned installation receipt yourself.
    ///
    /// # Errors
    ///
    /// Deadline setup can return `InvalidInput`. Failure to generate an attempt ID
    /// returns `RuntimeUnavailable`. Inspect `Ok(report)` for
    /// failed verification, uncertain installation and checkpoint errors such as `CallbackFailed`
    /// or `CallbackPanicked`.
    pub async fn install_kernel_upgrade(
        &self,
        archive: crate::LocalAbsolutePath,
        target: &OfficialProgram,
        options: OperationOptions,
    ) -> Result<KernelInstallationReport> {
        crate::error::at_entry!("ManagedInstance::install_kernel_upgrade", async move {
            let context = options.start()?;
            let result = Box::pin(self.install_fixed_kernel(
                archive.into_path_buf(),
                target,
                &context,
                context.deadline,
            ))
            .await;
            if let Ok(report) = &result {
                context.finish_diagnostics(report.completion());
            }
            context.phase(OperationPhase::Finished);
            result
        })
        .await
    }

    /// Install and verify the fixed program, then start it on the same private
    /// state when needed. This permits one SDK startup after the old writer
    /// exits. The loaded program must match the target digest and authenticate
    /// with the original device identity. An installation failure or unknown
    /// disk state prevents startup.
    ///
    /// Save an offline state backup before changing versions. Readiness
    /// establishes management access and executable identity; application data
    /// and database compatibility require their own checks.
    ///
    /// # Errors
    ///
    /// Deadline setup can return `InvalidInput`. Failure to generate an attempt ID
    /// returns `RuntimeUnavailable`. Inspect `Ok(report)` for
    /// failed verification, uncertain installation and checkpoint errors such as `CallbackFailed`
    /// or `CallbackPanicked`.
    pub async fn upgrade_kernel_and_wait_ready(
        &mut self,
        archive: crate::LocalAbsolutePath,
        target: &OfficialProgram,
        options: OperationOptions,
    ) -> Result<KernelReadinessReport> {
        crate::error::at_entry!(
            "ManagedInstance::upgrade_kernel_and_wait_ready",
            async move {
                let context = options.start()?;
                let result = Box::pin(self.upgrade_fixed_kernel_ready(
                    archive.into_path_buf(),
                    target,
                    &context,
                ))
                .await;
                if let Ok(report) = &result {
                    context.finish_diagnostics(report.completion());
                }
                context.phase(OperationPhase::Finished);
                result
            }
        )
        .await
    }

    async fn upgrade_fixed_kernel_ready(
        &mut self,
        archive: PathBuf,
        target: &OfficialProgram,
        context: &OperationContext,
    ) -> Result<KernelReadinessReport> {
        let installation_deadline = context.started
            + context
                .deadline
                .duration_since(context.started)
                .mul_f64(3.0 / 4.0);
        let original_identity = self.client().instance().device_id.clone();
        let installation = self
            .install_fixed_kernel(archive, target, context, installation_deadline)
            .await?;
        let mut report = KernelReadinessReport {
            outcome: KernelReadinessOutcome::InstallationUnconfirmed,
            installation,
            sdk_start_attempted: false,
            transition: None,
            readiness_error: None,
        };
        match report.installation.outcome {
            KernelInstallationOutcome::AlreadyInstalled => {
                report.outcome = KernelReadinessOutcome::InstalledReadinessUnconfirmed;
                let result = context
                    .wait(context.deadline, START, async {
                        let identity = self.observe_owned_control_identity().await?;
                        if identity.engine_version().version != target.version().as_str() {
                            return Err(Error::ManagedFailure {
                                reason: "running versions do not match the verified target program",
                                context: crate::error::context!(
                                    "ManagedInstance::upgrade_kernel_and_wait_ready",
                                    Dispatch
                                ),
                            });
                        }
                        Ok(())
                    })
                    .await;
                match result {
                    Ok(()) => report.outcome = KernelReadinessOutcome::AlreadyReady,
                    Err(source) => report.readiness_error = Some(source),
                }
            }
            KernelInstallationOutcome::Installed => {
                report.outcome = KernelReadinessOutcome::InstalledReadinessUnconfirmed;
                let result = context.wait(context.deadline, START, async {
                    let expected = report.installation.installation.receipt.target_program_sha256()
                        .ok_or(Error::ManagedFailure { reason: "the verified installation has no target executable digest", context:crate::error::context!("ManagedInstance::upgrade_kernel_and_wait_ready",Dispatch) })?;
                    let program = self.selected_program().clone()
                        .expected_sha256(expected);
                    if Instant::now() >= context.deadline {
                        return Err(Error::Timeout { operation: START, source:None, context:crate::error::context!("ManagedInstance::upgrade_kernel_and_wait_ready",Receive) });
                    }
                    context.phase(OperationPhase::Starting);
                    report.sdk_start_attempted = true;
                    let old_exit = report.installation.original_exit.clone()
                        .ok_or(Error::ManagedFailure { reason: "the original upgrade owner has no confirmed exit", context:crate::error::context!("ManagedInstance::upgrade_kernel_and_wait_ready",Dispatch) })?;
                    let origin = self.restart_origin(false);
                    let transition = self
                        .start_on_stopped_state(program, old_exit, context.deadline, origin)
                        .await?;
                    let current = self.client().instance();
                    if current.device_id != original_identity
                        || current.version.version != target.version().as_str()
                        || transition.current_program.sha256 != expected
                    {
                        return Err(Error::ManagedFailure { reason: "the newly started owner did not authenticate as the requested device and program", context:crate::error::context!("ManagedInstance::upgrade_kernel_and_wait_ready",Dispatch) });
                    }
                    Ok(transition)
                }).await;
                match result {
                    Ok(transition) => {
                        report.transition = Some(transition);
                        report.outcome = KernelReadinessOutcome::Ready;
                    }
                    Err(source) => report.readiness_error = Some(source),
                }
            }
            _ => {}
        }
        Ok(report)
    }

    pub(super) async fn first_installation_identity(
        &self,
        context: &OperationContext,
        read_deadline: Instant,
        admission_attempts: &mut u8,
    ) -> (
        crate::internal::retry::FirstRead,
        Result<crate::client::ControlIdentityObservation>,
    ) {
        crate::internal::retry::FirstRead::observe(context.wait(read_deadline, CHECK, async {
            *admission_attempts = 1;
            self.observe_owned_control_identity().await
        }))
        .await
    }

    async fn install_fixed_kernel(
        &self,
        archive: PathBuf,
        target: &OfficialProgram,
        context: &OperationContext,
        deadline: Instant,
    ) -> Result<KernelInstallationReport> {
        let client = self.client();
        let generation = self.control_generation();
        let mut attempt = UpgradeAttempt::new(
            UpgradeAction::ManagementArchive,
            client.instance().device_id.clone(),
            deadline.duration_since(context.started),
        )?;
        attempt.set_owner_generation(self.generation);
        attempt.set_archive(target.archive_sha256());
        let mut admission_attempts = 0;
        let mut first_admission_failure = None;
        let mut admission_retry = None;
        let mut mutation_guard = None;

        let prepared = context
            .wait(deadline, CHECK, async {
                context.phase(OperationPhase::Checking);
                mutation_guard = Some(client.lock_for_kernel_upgrade().await);
                self.require_control_generation(&generation)?;
                let scope = self
                    .bind_upgrade_position(target, deadline.into_std(), true)
                    .await?;
                let current_target = scope.previous == scope.target;
                attempt.bind_observation(self.generation, scope.clone());

                // Verify all local bytes before the last remote identity check.
                let file = if current_target {
                    None
                } else {
                    Some(Client::prepare_kernel_archive(archive, target).await?)
                };
                let now = Instant::now();
                let available = deadline.saturating_duration_since(now);
                let dispatch_deadline = now + available.mul_f64(2.0 / 3.0);
                let retry = context.read_retries_enabled(self.options.transient_read_retries);
                let read_deadline = if retry {
                    now + (dispatch_deadline.duration_since(now) / 2).min(Duration::from_secs(5))
                } else {
                    dispatch_deadline
                };
                let (headers, first) = self
                    .first_installation_identity(context, read_deadline, &mut admission_attempts)
                    .await;
                if let Err(source) = first {
                    let delay = retry_delay(attempt.operation_id());
                    let executor = match crate::internal::retry::ReadRetryExecutor::reserve(
                        client,
                        retry,
                        dispatch_deadline,
                        delay,
                        headers,
                        &source,
                    ) {
                        Ok(executor) => executor,
                        Err(decision) => {
                            admission_retry = Some(decision);
                            return Err(source);
                        }
                    };
                    admission_retry = Some(ReadRetryDecision::Permitted);
                    first_admission_failure = Some(source);
                    context.phase(OperationPhase::WaitingToRetry);
                    context
                        .wait(dispatch_deadline, CHECK, async {
                            tokio::time::sleep(delay).await;
                            self.require_control_generation(&generation)?;
                            admission_attempts = 2;
                            context.phase(OperationPhase::Checking);
                            executor.owned_identity(self).await
                        })
                        .await?;
                }
                let Some(file) = file else {
                    scope
                        .verify_before_upload(dispatch_deadline.into_std())
                        .await?;
                    self.require_control_generation(&generation)?;
                    return Ok(UploadResult::AlreadyInstalled);
                };
                context
                    .save_upgrade(dispatch_deadline, || attempt.before_upload())
                    .await?;
                context
                    .wait(dispatch_deadline, UPLOAD, async {
                        scope
                            .verify_before_upload(dispatch_deadline.into_std())
                            .await?;
                        self.require_control_generation(&generation)?;
                        if Instant::now() >= dispatch_deadline {
                            return Err(Error::Timeout {
                                operation: UPLOAD,
                                source: None,
                                context: crate::error::context!(
                                    "ManagedInstance::upgrade_kernel_and_wait_ready",
                                    Receive
                                ),
                            });
                        }
                        client
                            .upload_prepared_kernel_archive(
                                file,
                                target,
                                Some(&attempt.progress),
                                Some(context),
                            )
                            .await?;
                        Ok(UploadResult::Acknowledged)
                    })
                    .await
            })
            .await;

        let already_installed = matches!(prepared, Ok(UploadResult::AlreadyInstalled));
        let result = prepared
            .map(|_| ())
            .map_err(|source| attempt.upload_error(source));
        let installation = attempt.finish(result, |_| {
            if already_installed {
                UpgradeOutcome::NotSubmitted
            } else {
                UpgradeOutcome::Acknowledged
            }
        });
        let mut report = KernelInstallationReport {
            outcome: KernelInstallationOutcome::NotInstalled,
            installation,
            admission_attempts,
            first_admission_failure,
            admission_retry,
            original_exit: None,
            disk: None,
            verification_error: None,
            persistence_error: None,
        };
        let checkpoint = UpgradeCheckpoint::finished(&report.installation.receipt);
        let save = context.save_upgrade(deadline, || checkpoint);
        let verify =
            self.verify_fixed_installation(&mut report, already_installed, context, deadline);
        let (saved, ()) = tokio::join!(save, verify);
        report.persistence_error = saved.err();
        drop(mutation_guard);
        Ok(report)
    }

    async fn verify_fixed_installation(
        &self,
        report: &mut KernelInstallationReport,
        already_installed: bool,
        context: &OperationContext,
        deadline: Instant,
    ) {
        report.outcome = self.shutdown_admission.begin_installation_verification(
            already_installed,
            report.installation.receipt.outcome(),
            context,
            deadline,
        );
        if report.outcome != KernelInstallationOutcome::Unconfirmed {
            return;
        }
        let verified = context
            .wait(deadline, VERIFY, async {
                context.phase(OperationPhase::Verifying);
                report.original_exit = Some(self.observe_exit().await?);
                self.observe_bound_upgrade_program(
                    &report.installation.receipt,
                    remaining_until(deadline, VERIFY)?,
                    true,
                )
                .await
            })
            .await;
        match verified {
            Ok(final_disk) => {
                if final_disk.current_sha256.is_some() {
                    context.note_verified_read();
                }
                report.outcome = match final_disk.comparison {
                    UpgradeProgramMatch::Target => KernelInstallationOutcome::Installed,
                    UpgradeProgramMatch::Previous => {
                        KernelInstallationOutcome::PreviousProgramRemains
                    }
                    _ => KernelInstallationOutcome::Unconfirmed,
                };
                report.disk = Some(final_disk);
            }
            Err(source) => report.verification_error = Some(source),
        }
    }
}

impl super::ShutdownAdmission {
    fn begin_installation_verification(
        &self,
        already_installed: bool,
        outcome: UpgradeOutcome,
        context: &OperationContext,
        deadline: Instant,
    ) -> KernelInstallationOutcome {
        if already_installed {
            context.note_verified_read();
            return KernelInstallationOutcome::AlreadyInstalled;
        }
        if !matches!(
            outcome,
            UpgradeOutcome::Acknowledged | UpgradeOutcome::Unknown
        ) {
            return KernelInstallationOutcome::NotInstalled;
        }
        // A self-exit can leave the owner cleaning up while verification waits.
        self.extend_cleanup(deadline);
        KernelInstallationOutcome::Unconfirmed
    }
}

#[cfg(test)]
#[tokio::test]
async fn installation_verification_only_extends_cleanup_when_waiting_for_exit() -> Result<()> {
    let admission = super::ShutdownAdmission::default();
    let now = std::time::Instant::now();
    let long = now + Duration::from_secs(45);
    let short = now + Duration::from_secs(30);
    let context =
        OperationOptions::new(crate::NonZeroTimeout::new(Duration::from_secs(45))?).start()?;
    for (already_installed, outcome, expected) in [
        (
            true,
            UpgradeOutcome::NotSubmitted,
            KernelInstallationOutcome::AlreadyInstalled,
        ),
        (
            false,
            UpgradeOutcome::NotSubmitted,
            KernelInstallationOutcome::NotInstalled,
        ),
        (
            false,
            UpgradeOutcome::Rejected,
            KernelInstallationOutcome::NotInstalled,
        ),
    ] {
        assert_eq!(
            admission.begin_installation_verification(
                already_installed,
                outcome,
                &context,
                long.into()
            ),
            expected
        );
        assert_eq!(
            admission.cleanup_deadline(now),
            now + Duration::from_secs(5)
        );
    }
    for (outcome, deadline, expected) in [
        (UpgradeOutcome::Unknown, short, short),
        (UpgradeOutcome::Acknowledged, long, long),
        (UpgradeOutcome::Acknowledged, short, long),
    ] {
        assert_eq!(
            admission.begin_installation_verification(false, outcome, &context, deadline.into()),
            KernelInstallationOutcome::Unconfirmed
        );
        assert_eq!(admission.cleanup_deadline(now), expected);
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn expired_installation_budget_is_distinct_from_zero_observation_input() {
    let expired = Instant::now();
    assert!(matches!(
        remaining_until(expired, VERIFY),
        Err(Error::Timeout {
            operation: VERIFY,
            ..
        })
    ));
    assert!(matches!(
        super::upgrade_observation::read_deadline(Duration::ZERO),
        Err(Error::InvalidInput { .. })
    ));
}
