//! Explicit stopped-state CLI upgrades with exact child containment.
use super::ManagedInstance;
use crate::{
    upgrade_receipt::UpgradeAttempt, Error, OfficialProgram, ProcessDiagnostic, Result,
    UpgradeAction, UpgradeOperationResult, UpgradeOutcome,
};
use std::{fmt, time::Duration};

/// Explicit native CLI operation. Provider/from-URL modes can overwrite the
/// selected executable; they do not use the SDK's checksum-pinned downloader.
#[derive(Clone)]
pub enum KernelUpgradeCommand {
    /// Run only the kernel provider availability check.
    /// **Compatibility only.** The v2.33.2 hardcoded feed may use plaintext HTTP assets and lacks Windows ARM64 packages. No automatic fallback.
    Check,
    /// Perform the upgrade selected by the kernel's current provider.
    /// **Compatibility only.** The v2.33.2 hardcoded feed may use plaintext HTTP assets and lacks Windows ARM64 packages. No automatic fallback.
    Provider,
    /// Force the explicitly supplied HTTP(S) archive URL. The kernel handles
    /// transport/extraction; this is not an SDK SHA-256 validation guarantee.
    /// **Compatibility only.** The v2.33.2 hardcoded feed may use plaintext HTTP assets and lacks Windows ARM64 packages. No automatic fallback.
    FromUrl(crate::admin::HttpUrl),
}
impl fmt::Debug for KernelUpgradeCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Check => "Check",
            Self::Provider => "Provider",
            Self::FromUrl(_) => "FromUrl([REDACTED])",
        })
    }
}
/// Actual contained CLI exit and bounded private output. Exit zero alone does
/// not establish replacement, database compatibility or future readiness.
#[derive(Debug)]
pub struct KernelUpgradeExit {
    /// Actual native exit code; provider check may use a nonzero available code.
    pub code: Option<i32>,
    /// Exact helper containment has ended, including descendant cleanup.
    pub tree_stopped: bool,
    /// True only for native exit 1 containing the fixed kernel's exact known
    /// no-matching-release diagnostic. Other failures remain unclassified.
    pub release_unavailable: bool,
    /// Output can contain private data; explicitly inspect only when needed.
    pub diagnostic: ProcessDiagnostic,
}
impl ManagedInstance {
    /// Run one CLI upgrade/check against this already normally stopped owner.
    /// The SDK state lease remains held through contained CLI exit. The upstream
    /// lock is checked, then released before spawn so the CLI can own it itself.
    /// No implicit stop/start, retry, fallback or rollback occurs. Select a
    /// dedicated writable program copy for modifying commands, never a shared
    /// cache generation. Supply the new hash explicitly before restarting.
    ///
    /// Cancellation/deadline requests exact helper cleanup; the private worker
    /// retains locks until cleanup ends. A mutation may already have occurred.
    /// This invalidates the old clean-generation backup claim even for checks;
    /// successfully start and normally stop again before taking a new snapshot.
    ///
    /// Pass `None` for `Check`. Passing `Some` produces a `QueryFailed` receipt
    /// with an inner `InvalidInput` before the helper starts.
    ///
    /// For `Provider` and `FromUrl`, pass `Some(&target)` before launch to compare
    /// the executable later with [`ManagedInstance::observe_upgrade_program`].
    /// Choose a supported standard v2.33.2 build matching the engine OS and
    /// architecture with a digest different from the original. Failed binding
    /// prevents launch. The target neither selects nor verifies the CLI download.
    ///
    /// With `None`, a modifying command can still run. Its receipt cannot be
    /// bound later. Expect `Unconfirmed(NoTrustedTarget)` after an uncertain write.
    ///
    /// # Errors
    ///
    /// If attempt setup fails, no receipt is returned. Otherwise check the inner
    /// result and receipt for helper launch, exit and cleanup evidence.
    pub async fn run_cli_upgrade(
        &mut self,
        command: KernelUpgradeCommand,
        target: Option<&OfficialProgram>,
        timeout: crate::NonZeroTimeout,
    ) -> Result<UpgradeOperationResult<KernelUpgradeExit>> {
        crate::error::at_entry!("ManagedInstance::run_cli_upgrade", async move {
            let timeout = timeout.as_duration();
            self.run_cli_upgrade_receipt_inner(command, timeout, target)
                .await
        })
        .await
    }

    /// Submit once without waiting for installation or readiness. A configured
    /// checkpoint sink must persist the pre-upload intent before dispatch.
    /// Keep the returned receipt for subsequent observation.
    ///
    /// Upload the selected fixed archive to this running owner and bind its
    /// trusted executable digest to the same attempt. Use a dedicated, writable
    /// local executable that no other application manages.
    ///
    /// After an uncertain result, use [ManagedInstance::observe_upgrade_program]
    /// when the original tree and its state lease have finished naturally.
    ///
    /// # Errors
    ///
    /// Setup can fail before the SDK creates an attempt. Once recorded, inspect
    /// the receipt and inner result before considering any further upload.
    pub async fn upload_kernel_upgrade(
        &self,
        archive: crate::LocalAbsolutePath,
        target: &OfficialProgram,
        options: crate::OperationOptions,
    ) -> Result<UpgradeOperationResult<()>> {
        crate::error::at_entry!("ManagedInstance::upload_kernel_upgrade", async move {
            let context = options.start()?;
            let timeout = context.deadline.duration_since(context.started);
            let generation = self.control_generation();
            let mut attempt = UpgradeAttempt::new(
                UpgradeAction::ManagementArchive,
                self.client().instance().device_id.clone(),
                timeout,
            )?;
            attempt.set_owner_generation(self.generation);
            attempt.set_archive(target.archive_sha256());
            let client = self.client();
            const UPLOAD: &str = "upload fixed kernel upgrade";
            let result = context
                .wait(context.deadline, UPLOAD, async {
                    self.require_control_generation(&generation)?;
                    let scope = self
                        .bind_upgrade_observation(target, attempt.deadline)
                        .await?;
                    attempt.bind_observation(self.generation, scope.clone());
                    let file =
                        crate::Client::prepare_kernel_archive(archive.into_path_buf(), target)
                            .await?;
                    let _guard = client.lock_for_kernel_upgrade().await;
                    self.require_control_generation(&generation)?;
                    client.system_status().await?;
                    context
                        .save_upgrade(context.deadline, || attempt.before_upload())
                        .await?;
                    scope
                        .verify_before_upload(context.deadline.into_std())
                        .await?;
                    self.require_control_generation(&generation)?;
                    client
                        .upload_prepared_kernel_archive(
                            file,
                            target,
                            Some(&attempt.progress),
                            Some(&context),
                        )
                        .await
                })
                .await
                .map_err(|source| attempt.upload_error(source));
            context.phase(crate::OperationPhase::Finished);
            Ok(attempt.finish(result, |_| UpgradeOutcome::Acknowledged))
        })
        .await
    }

    async fn run_cli_upgrade_receipt_inner(
        &mut self,
        command: KernelUpgradeCommand,
        timeout: Duration,
        target: Option<&OfficialProgram>,
    ) -> Result<UpgradeOperationResult<KernelUpgradeExit>> {
        let action = match &command {
            KernelUpgradeCommand::Check => UpgradeAction::CliCheck,
            KernelUpgradeCommand::Provider => UpgradeAction::CliProvider,
            KernelUpgradeCommand::FromUrl(_) => UpgradeAction::CliFromUrl,
        };
        let mut attempt =
            UpgradeAttempt::new(action, self.client().instance().device_id.clone(), timeout)?;
        attempt.set_owner_generation(self.generation);
        if let Some(target) = target {
            if action.is_query() {
                return Ok(attempt.finish(
                    Err(Error::InvalidInput {
                        reason: "target receipts are for explicit modifying CLI commands",
                        issue: crate::InputIssue::Format,
                        context: crate::error::context!(
                            "ManagedInstance::run_cli_upgrade",
                            Validate,
                            Some("target")
                        ),
                    }),
                    |_| UpgradeOutcome::Queried,
                ));
            }
            attempt.set_archive(target.archive_sha256());
            match self
                .bind_upgrade_observation(target, attempt.deadline)
                .await
            {
                Ok(scope) => attempt.bind_observation(self.generation, scope),
                Err(source) => {
                    return Ok(attempt.finish(Err(source), |_| UpgradeOutcome::Acknowledged))
                }
            }
        }
        let result = self
            .run_cli_upgrade_inner(command, timeout, Some(&attempt))
            .await;
        Ok(attempt.finish(result, |exit| {
            if exit.release_unavailable {
                UpgradeOutcome::ReleaseUnavailable
            } else if action.is_query() {
                if exit.code == Some(0) {
                    UpgradeOutcome::Queried
                } else {
                    UpgradeOutcome::QueryFailed
                }
            } else if exit.code == Some(0) {
                UpgradeOutcome::Acknowledged
            } else {
                UpgradeOutcome::Unknown
            }
        }))
    }

    async fn run_cli_upgrade_inner(
        &mut self,
        command: KernelUpgradeCommand,
        timeout: Duration,
        attempt: Option<&UpgradeAttempt>,
    ) -> Result<KernelUpgradeExit> {
        if !self.state_ready_for_backup
            || !self.exit_snapshot().is_some_and(|e| {
                e.tree_stopped && e.state_released && !e.forced && e.code == Some(0)
            })
        {
            return Err(Error::ManagedFailure {
                reason: "CLI upgrade requires a known normally stopped owner",
                context: crate::error::context!("ManagedInstance::run_cli_upgrade", Dispatch),
            });
        }
        let mut arguments = vec!["upgrade".to_owned()];
        match &command {
            KernelUpgradeCommand::Check => arguments.push("--check-only".to_owned()),
            KernelUpgradeCommand::Provider => {}
            KernelUpgradeCommand::FromUrl(url) => {
                arguments.extend(["--from".to_owned(), url.as_str().to_owned()])
            }
        }
        let exit = self
            .run_stopped_cli_observed(
                super::command::CliPlan {
                    arguments,
                    positional: Vec::new(),
                    operation: "run kernel CLI upgrade",
                    may_modify: !matches!(command, KernelUpgradeCommand::Check),
                    clean_stop_required: true,
                },
                timeout,
                attempt,
            )
            .await?;
        Ok(KernelUpgradeExit {
            code: exit.code,
            tree_stopped: exit.tree_stopped,
            release_unavailable: !matches!(command, KernelUpgradeCommand::FromUrl(_))
                && exit.code == Some(1)
                && exit
                    .diagnostic
                    .body_bytes()
                    .windows(crate::upgrades::NO_MATCHING_RELEASE.len())
                    .any(|w| w == crate::upgrades::NO_MATCHING_RELEASE),
            diagnostic: exit.diagnostic,
        })
    }
}
