//! Explicit kernel upgrade calls and opt-in retries for trusted reads.
use super::{checked_response, mutation_error, send_bounded_observing_headers, Client};
use crate::{
    operation_options::OperationContext,
    upgrade_receipt::{UpgradeAttempt, UpgradeProgress},
    Error, FailedUpgradeRead, KernelUpgradeCheck, OfficialProgram, OperationOptions,
    OperationPhase, ReadRetryDecision, ResponseDiagnostic, Result, UpgradeAction, UpgradeDispatch,
    UpgradeOperationResult, UpgradeOutcome, UpgradeQueryReport,
};
use std::{
    fs::File,
    io::Seek,
    path::{Path, PathBuf},
    time::Duration,
};

impl Client {
    async fn query_kernel_upgrade_in(
        &self,
        context: &OperationContext,
        deadline: tokio::time::Instant,
    ) -> Result<UpgradeQueryReport> {
        let attempt = UpgradeAttempt::new(
            UpgradeAction::ManagementCheck,
            self.instance().device_id.clone(),
            deadline.duration_since(context.started),
        )?;
        let retry = context.read_retries_enabled(self.transient_read_retries);
        let first_deadline = if retry {
            context.started + deadline.duration_since(context.started).mul_f64(4.0 / 5.0)
        } else {
            deadline
        };
        let (first, result) = crate::internal::retry::FirstRead::observe(self.read_kernel_release(
            context,
            first_deadline,
            &attempt,
        ))
        .await;
        let delay = super::retry_delay(attempt.operation_id());
        let reservation = result.as_ref().err().map(|error| {
            crate::internal::retry::ReadRetryExecutor::reserve(
                self, retry, deadline, delay, first, error,
            )
        });
        let executor = match reservation {
            Some(Ok(executor)) => executor,
            other => {
                return Ok(UpgradeQueryReport {
                    first_failed_attempt: None,
                    retry_decision: other.and_then(|r| r.err()),
                    final_attempt: attempt.finish(result, |_| UpgradeOutcome::Queried),
                })
            }
        };
        let retry_decision = Some(ReadRetryDecision::Permitted);
        let next = attempt.repeat_read();
        let initial = attempt.finish(result, |_| UpgradeOutcome::Queried);
        let first_failed_attempt = initial.result.err().map(|source| FailedUpgradeRead {
            receipt: initial.receipt,
            source,
        });
        context.phase(OperationPhase::WaitingToRetry);
        let delay = context
            .wait(deadline, "retry the kernel release check", async {
                tokio::time::sleep(delay).await;
                Ok(())
            })
            .await;
        let result = match delay {
            Ok(()) => executor.kernel_release(context, deadline, &next).await,
            Err(error) => Err(error),
        };
        Ok(UpgradeQueryReport {
            first_failed_attempt,
            retry_decision,
            final_attempt: next.finish(result, |_| UpgradeOutcome::Queried),
        })
    }

    pub(crate) async fn read_kernel_release(
        &self,
        context: &OperationContext,
        deadline: tokio::time::Instant,
        attempt: &UpgradeAttempt,
    ) -> Result<KernelUpgradeCheck> {
        context
            .wait(deadline, "check the kernel release", async {
                context.phase(OperationPhase::Checking);
                self.observe_control_identity().await?;
                self.check_kernel_upgrade_response(Some(&attempt.progress))
                    .await
            })
            .await
    }

    pub(super) async fn check_kernel_upgrade_inner(
        &self,
        progress: Option<UpgradeProgress>,
    ) -> Result<KernelUpgradeCheck> {
        self.system_status().await?;
        self.check_kernel_upgrade_response(progress.as_ref()).await
    }

    async fn check_kernel_upgrade_response(
        &self,
        progress: Option<&UpgradeProgress>,
    ) -> Result<KernelUpgradeCheck> {
        let operation = "check kernel upgrade";
        let request = self.connection.authorized_request(
            reqwest::Method::GET,
            self.connection.management_url("rest/system/upgrade", &[])?,
            None,
        );
        let (status, body) = self
            .send_upgrade(operation, request, false, progress, None)
            .await
            .map_err(classify_release_unavailable)?;
        let value: KernelUpgradeCheck =
            serde_json::from_slice(&body).map_err(|source| Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(status, &body)),
                issue: crate::ResponseIssue::Decode,
                source: Some(crate::OpaqueError::new(
                    source,
                    crate::ErrorCategory::Transport,
                )),
                context: crate::error::context!("UpgradesClient::query_provider", Receive),
            })?;
        if value.running.is_empty() || value.latest.is_empty() {
            return Err(Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(status, body)),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("UpgradesClient::query_provider", Receive),
            });
        }
        Ok(value)
    }

    async fn request_server_selected_upgrade_inner(
        &self,
        progress: Option<UpgradeProgress>,
    ) -> Result<()> {
        let operation = "request server-selected upgrade";
        let _guard = self.connection.mutation_lock.lock().await;
        self.system_status().await?;
        let request = self.connection.authorized_request(
            reqwest::Method::POST,
            self.connection.management_url("rest/system/upgrade", &[])?,
            None,
        );
        let (status, body) = self
            .send_upgrade(operation, request, true, progress.as_ref(), None)
            .await
            .map_err(classify_release_unavailable)?;
        acknowledge(operation, status, body)
    }

    pub(crate) async fn upload_kernel_upgrade_attempt(
        &self,
        archive: PathBuf,
        program: &OfficialProgram,
        mut attempt: UpgradeAttempt,
    ) -> UpgradeOperationResult<()> {
        attempt.set_archive(program.archive_sha256());
        Self::run_upgrade_attempt(
            attempt,
            UpgradeAction::ManagementArchive,
            "upload fixed kernel upgrade",
            |progress| self.upload_kernel_upgrade_inner(archive, program, Some(progress)),
        )
        .await
    }

    async fn upload_kernel_upgrade_inner(
        &self,
        path: PathBuf,
        program: &OfficialProgram,
        progress: Option<UpgradeProgress>,
    ) -> Result<()> {
        let file = Self::prepare_kernel_archive(path, program).await?;
        let _guard = self.connection.mutation_lock.lock().await;
        self.system_status().await?;
        self.upload_prepared_kernel_archive(file, program, progress.as_ref(), None)
            .await
    }

    pub(crate) async fn prepare_kernel_archive(
        path: PathBuf,
        program: &OfficialProgram,
    ) -> Result<File> {
        if program.archive_bytes() > 128 * 1024 * 1024 {
            return Err(Error::InvalidArtifact {
                reason: "archive exceeds the kernel upload bound",
                source: None,
                kind: crate::ArtifactKind::Executable,
                context: crate::error::context!("UpgradesClient::upload_archive", Verify),
            });
        }
        if !path.is_absolute() {
            return Err(Error::InvalidInput {
                reason: "upgrade archive must be an absolute local path",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("UpgradesClient::upload_archive", Validate),
            });
        }
        let expected_len = program.archive_bytes();
        let expected_sha = program.archive_sha256();
        tokio::task::spawn_blocking(crate::managed::blocking_work(
            &const { crate::ErrorLocation::new("UpgradesClient::upload_archive", None) },
            move || prepare_archive(&path, expected_len, expected_sha),
        ))
        .await
        .map_err(|source| Error::TaskFailed {
            source: Some(crate::OpaqueError::new(
                source,
                crate::ErrorCategory::LocalSystem,
            )),
            context: crate::error::context!("UpgradesClient::upload_archive", Dispatch),
        })?
    }

    pub(crate) async fn lock_for_kernel_upgrade(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.connection.mutation_lock.lock().await
    }

    pub(crate) async fn upload_prepared_kernel_archive(
        &self,
        file: File,
        program: &OfficialProgram,
        progress: Option<&UpgradeProgress>,
        context: Option<&OperationContext>,
    ) -> Result<()> {
        let operation = "upload fixed kernel upgrade";
        let part = reqwest::multipart::Part::stream_with_length(
            reqwest::Body::from(tokio::fs::File::from_std(file)),
            program.archive_bytes(),
        )
        .file_name(program.archive_filename().to_owned());
        let request = self
            .connection
            .http
            .post(
                self.connection
                    .management_url("rest/system/upgrade/upload", &[])?,
            )
            .header("X-API-Key", self.connection.key.header())
            .multipart(reqwest::multipart::Form::new().part("file", part));
        if let Some(context) = context {
            context.phase(OperationPhase::Submitting);
            context.note_diagnostic_write(crate::OperationDiagnosticWrite::ProgramUpload);
        }
        let (status, body) = self
            .send_upgrade(operation, request, true, progress, context)
            .await?;
        acknowledge(operation, status, body)
    }

    async fn send_upgrade(
        &self,
        operation: &'static str,
        request: reqwest::RequestBuilder,
        mutation: bool,
        progress: Option<&UpgradeProgress>,
        context: Option<&OperationContext>,
    ) -> Result<(u16, Vec<u8>)> {
        let Some(progress) = progress else {
            return self
                .connection
                .request_prepared(operation, request, mutation)
                .await;
        };
        progress.dispatch(UpgradeDispatch::Http {
            status: None,
            complete: false,
        });
        let response = send_bounded_observing_headers(
            operation,
            request,
            mutation,
            self.connection.response_limit,
            |status| {
                if let Some(context) = context {
                    context.note_diagnostic_response(status, false);
                }
                progress.dispatch(UpgradeDispatch::Http {
                    status: Some(status),
                    complete: false,
                });
            },
        )
        .await?;
        if let Some(context) = context {
            context.note_diagnostic_response(response.status, true);
        }
        progress.dispatch(UpgradeDispatch::Http {
            status: Some(response.status),
            complete: true,
        });
        let response = checked_response(operation, response, mutation)?;
        Ok((response.status, response.body))
    }

    async fn upgrade_with_receipt<T, F>(
        &self,
        action: UpgradeAction,
        operation: &'static str,
        timeout: Duration,
        run: impl FnOnce(UpgradeProgress) -> F,
    ) -> Result<UpgradeOperationResult<T>>
    where
        F: std::future::Future<Output = Result<T>>,
    {
        let attempt = UpgradeAttempt::new(action, self.instance().device_id.clone(), timeout)?;
        Ok(Self::run_upgrade_attempt(attempt, action, operation, run).await)
    }

    async fn run_upgrade_attempt<T, F>(
        attempt: UpgradeAttempt,
        action: UpgradeAction,
        operation: &'static str,
        run: impl FnOnce(UpgradeProgress) -> F,
    ) -> UpgradeOperationResult<T>
    where
        F: std::future::Future<Output = Result<T>>,
    {
        let deadline = tokio::time::Instant::from_std(attempt.deadline);
        let result = match tokio::time::timeout_at(deadline, run(attempt.progress.clone())).await {
            Ok(result) => result,
            Err(_) => {
                let error = Error::Timeout {
                    operation,
                    source: None,
                    context: crate::error::context!("UpgradesClient::query_provider_once", Receive),
                };
                match attempt.dispatch() {
                    UpgradeDispatch::Http { status, complete } => Err(mutation_error(
                        operation,
                        !action.is_query(),
                        error.observed(status, complete),
                    )),
                    _ => Err(error),
                }
            }
        };
        attempt.finish(result, |_| {
            if action.is_query() {
                UpgradeOutcome::Queried
            } else {
                UpgradeOutcome::Acknowledged
            }
        })
    }
}
impl crate::managed::UpgradesClient<'_> {
    /// Read the running engine's available release and keep the request evidence.
    ///
    /// A handle configured with [Client::with_transient_read_retries] can make
    /// one extra read after an eligible timeout or connection interruption.
    /// The first attempt uses up to four fifths of the total time when enabled.
    /// Each attempt checks the selected version and device before querying the
    /// release provider. The query does not install a release.
    /// **Compatibility only.** The v2.33.2 hardcoded feed can serve plaintext HTTP assets and lacks Windows ARM64 packages. No automatic fallback.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the deadline cannot be established. Provider failures remain in
    /// `Ok(report)`.
    pub async fn query_provider(self, options: OperationOptions) -> Result<UpgradeQueryReport> {
        crate::error::at_entry!("UpgradesClient::query_provider", async move {
            let context = options.start()?;
            let result = self
                .0
                .query_kernel_upgrade_in(&context, context.deadline)
                .await;
            context.phase(OperationPhase::Finished);
            result
        })
        .await
    }

    /// Check once within a caller-supplied deadline and return the query receipt.
    /// A provider answer does not authorize or initiate an installation.
    /// **Compatibility only.** The v2.33.2 hardcoded feed can serve plaintext HTTP assets and lacks Windows ARM64 packages. No automatic fallback.
    ///
    /// # Errors
    ///
    /// Returns an error if the upgrade attempt cannot be prepared or identified. Inspect the
    /// returned receipt and inner result for dispatch and response failures.
    pub async fn query_provider_once(
        self,
        timeout: crate::NonZeroTimeout,
    ) -> Result<UpgradeOperationResult<KernelUpgradeCheck>> {
        crate::error::at_entry!("UpgradesClient::query_provider_once", async move {
            self.0
                .upgrade_with_receipt(
                    UpgradeAction::ManagementCheck,
                    "check kernel upgrade",
                    timeout.as_duration(),
                    |progress| self.0.check_kernel_upgrade_inner(Some(progress)),
                )
                .await
        })
        .await
    }

    /// Make one provider-selected installation request with a total deadline.
    /// Keep the receipt when no complete acknowledgement reaches the caller.
    /// **Compatibility only.** The v2.33.2 hardcoded feed can serve plaintext HTTP assets and lacks Windows ARM64 packages. No automatic fallback.
    ///
    /// # Errors
    ///
    /// Returns an error if the upgrade attempt cannot be prepared or identified. Inspect the
    /// returned receipt and inner result for dispatch and response failures.
    /// Distinguish preflight failures and explicit refusals in the inner result from
    /// [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown) after possible submission.
    pub async fn request_provider_upgrade(
        self,
        timeout: crate::NonZeroTimeout,
    ) -> Result<UpgradeOperationResult<()>> {
        crate::error::at_entry!("UpgradesClient::request_provider_upgrade", async move {
            self.0
                .upgrade_with_receipt(
                    UpgradeAction::ManagementProvider,
                    "request server-selected upgrade",
                    timeout.as_duration(),
                    |progress| self.0.request_server_selected_upgrade_inner(Some(progress)),
                )
                .await
        })
        .await
    }

    /// Verify and upload a fixed archive within a total deadline and return
    /// the receipt. The acknowledgement alone does not establish installation.
    ///
    /// # Errors
    ///
    /// Returns an error if the upgrade attempt cannot be prepared or identified. Inspect the
    /// returned receipt and inner result for dispatch and response failures.
    /// Distinguish preflight failures and explicit refusals in the inner result from
    /// [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown) after possible submission.
    pub async fn upload_archive(
        self,
        archive: crate::LocalAbsolutePath,
        program: &OfficialProgram,
        timeout: crate::NonZeroTimeout,
    ) -> Result<UpgradeOperationResult<()>> {
        crate::error::at_entry!("UpgradesClient::upload_archive", async move {
            let attempt = UpgradeAttempt::new(
                UpgradeAction::ManagementArchive,
                self.0.instance().device_id.clone(),
                timeout.as_duration(),
            )?;
            Ok(self
                .0
                .upload_kernel_upgrade_attempt(archive.into_path_buf(), program, attempt)
                .await)
        })
        .await
    }
}

pub(super) fn classify_release_unavailable(error: Error) -> Error {
    match error {
        Error::Http { response, .. } if crate::upgrades::is_missing_release(&response) => {
            Error::UpgradeReleaseUnavailable {
                response,
                context: crate::error::context!("UpgradesClient::upload_archive", Receive),
            }
        }
        Error::MutationOutcomeUnknown {
            operation, source, ..
        } => match *source {
            Error::Http { response, .. } if crate::upgrades::is_missing_release(&response) => {
                Error::UpgradeReleaseUnavailable {
                    response,
                    context: crate::error::context!("UpgradesClient::upload_archive", Receive),
                }
            }
            source => Error::MutationOutcomeUnknown {
                operation,
                source: Box::new(source),
                context: crate::error::context!("UpgradesClient::upload_archive", Dispatch),
            },
        },
        other => other,
    }
}

fn acknowledge(operation: &'static str, status: u16, body: Vec<u8>) -> Result<()> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Acknowledgement {
        ok: String,
    }
    if !super::json_object(&body)
        || !serde_json::from_slice::<Acknowledgement>(&body)
            .is_ok_and(|value| value.ok == "restarting")
    {
        return Err(Error::MutationOutcomeUnknown {
            operation,
            source: Box::new(Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(status, body)),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("Client::connect", Receive),
            }),
            context: crate::error::context!("UpgradesClient::upload_archive", Dispatch),
        });
    }
    Ok(())
}

fn prepare_archive(path: &Path, len: u64, sha: [u8; 32]) -> Result<File> {
    let io = |source| {
        Error::local_io(
            "verify local upgrade archive",
            source,
            crate::error::context!("UpgradesClient::upload_archive", Persist),
        )
    };
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = options.open(path).map_err(io)?;
    let metadata = file.metadata().map_err(io)?;
    let admissible = metadata.is_file() && metadata.len() == len;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let admissible = admissible
            && metadata.file_attributes()
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                == 0;
        if !admissible {
            return Err(Error::InvalidArtifact {
                reason: "upgrade input is not a matching regular archive",
                source: None,
                kind: crate::ArtifactKind::Executable,
                context: crate::error::context!("UpgradesClient::upload_archive", Verify),
            });
        }
    }
    if !admissible {
        return Err(Error::InvalidArtifact {
            reason: "upgrade input is not a matching regular archive",
            source: None,
            kind: crate::ArtifactKind::Executable,
            context: crate::error::context!("UpgradesClient::upload_archive", Verify),
        });
    }
    let (total, digest) =
        crate::internal::hex_digest::sha256_file_bounded(&mut file, len).map_err(io)?;
    if total != len || digest != sha {
        return Err(Error::InvalidArtifact {
            reason: "upgrade archive does not match its fixed SHA-256",
            source: None,
            kind: crate::ArtifactKind::Executable,
            context: crate::error::context!("UpgradesClient::upload_archive", Verify),
        });
    }
    file.rewind().map_err(io)?;
    Ok(file)
}
