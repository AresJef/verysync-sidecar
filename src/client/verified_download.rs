//! One verified single-file response and an optional exact suffix.

use std::{
    fs::File,
    future::Future,
    io::{self, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};

use reqwest::Response;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use super::{transport_error, Client};
use crate::{
    managed::{DownloadStaging, StagingSetupFailure},
    operation_options::OperationContext,
    Error, OperationPhase, ResourceByteRange, ResourceChecksum, ResourceDownload, ResourcePath,
    ResponseDiagnostic, Result, VerifiedDownloadOptions, VerifiedDownloadReport,
    BASELINE_ENGINE_VERSION,
};

const DOWNLOAD: &str = "download the verified single file";
const PUBLISH: &str = "publish the verified download";

#[derive(Clone, Copy, PartialEq, Eq)]
struct SourceVersion {
    bytes: u64,
    sha256: [u8; 32],
}

#[derive(Default)]
struct StagedBytes {
    bytes: u64,
    hash: Sha256,
}

impl Client {
    /// Download one file into a new absolute path and verify it before publication.
    ///
    /// The fixed engine must provide an authenticated SHA-256 for the regular
    /// source file. The SDK verifies the complete local bytes against that
    /// version, and publishes without replacing an existing path. Use trusted
    /// management transport and an existing destination directory that you control.
    ///
    /// With explicit `resume_once`, a partial transport failure can lead to
    /// one exact suffix request. The source version and private local prefix
    /// must still match. The ordinary streaming and archive APIs retain their
    /// original behavior. If a failure leaves staged data, inspect its private
    /// path through the returned report before choosing what to do with it.
    pub async fn download_file_and_verify(
        &self,
        path: &ResourcePath,
        destination: &Path,
        options: VerifiedDownloadOptions,
    ) -> Result<VerifiedDownloadReport> {
        if !destination.is_absolute() || destination.file_name().is_none() || options.max_bytes == 0
        {
            return Err(rejected(
                "a verified download requires an absolute output filename and positive byte bound",
            ));
        }
        if self.instance().version.version != BASELINE_ENGINE_VERSION {
            return Err(rejected(
                "the selected engine version has no verified single-file download contract",
            ));
        }
        let context = options.operation.start()?;
        let mut report = VerifiedDownloadReport {
            completed: None,
            staged_bytes: 0,
            data_requests: 0,
            source_sha256: None,
            resumed_range: None,
            initial_error: None,
            error: None,
            cleanup_error: None,
            partial: None,
            publication_entered: false,
            destination_check_failed: false,
        };
        let mut staged = StagedBytes::default();
        let mut registration = None;
        let result = context.wait(context.deadline, DOWNLOAD, async {
            context.phase(OperationPhase::Checking);
            match tokio::fs::symlink_metadata(destination).await {
                Ok(_) => {
                    report.destination_check_failed = true;
                    return Err(rejected("the selected output already exists"));
                }
                Err(source) if source.kind() == io::ErrorKind::NotFound => {}
                Err(source) => return Err(local("inspect the selected download destination", source)),
            }
            let version = self.verified_source_version(path).await?;
            if version.bytes > options.max_bytes {
                return Err(rejected("the selected file exceeds the explicit download byte bound"));
            }
            report.source_sha256 = Some(version.sha256);
            if options.expected_sha256.is_some_and(|expected| expected != version.sha256) {
                return Err(rejected("the source SHA-256 differs from the expected version"));
            }
            let (staging, file) = prepare_staging(&context, windows_sharing_retry_delay, || {
                let output_path = destination.to_path_buf();
                async move {
                    tokio::task::spawn_blocking(move || DownloadStaging::allocate(&output_path))
                        .await
                        .map_err(|source| local("join the private staging setup", io::Error::other(source)))?
                }
            }).await?;
            let staging = registration.insert(staging);
            let writer = Arc::new(file);
            let read_handle = writer.try_clone()
                .map_err(|source| local("duplicate the staged download handle", source))?;
            let mut output = tokio::fs::File::from_std(read_handle);
            let mut response = self.open_verified_stream(path, version, None, &mut report, &context).await?;
            let media_type = response.headers().get("content-type")
                .and_then(|value| value.to_str().ok()).map(str::to_owned);
            let first = stream_into_file(&mut response, &writer, staging, &mut staged, version.bytes).await;
            if let Err(source) = first {
                if !options.resume || !matches!(source, Error::Transport { .. } | Error::Timeout { .. })
                    || staged.bytes == 0 || staged.bytes >= version.bytes
                {
                    return Err(source);
                }
                report.initial_error = Some(source);
                self.require_same_file_version(path, version).await?;
                verify_staged_bytes(&mut output, staged.bytes, staged.hash.clone().finalize().into())
                    .await.inspect_err(|_| report.destination_check_failed = true)?;
                let range = ResourceByteRange::new(staged.bytes, version.bytes - 1)?;
                let mut suffix = self.open_verified_stream(path, version, Some(range), &mut report, &context).await?;
                stream_into_file(&mut suffix, &writer, staging, &mut staged, version.bytes).await?;
            }
            context.phase(OperationPhase::Verifying);
            if staged.bytes != version.bytes || <[u8; 32]>::from(staged.hash.clone().finalize()) != version.sha256 {
                return Err(rejected("the received file does not match the selected source SHA-256"));
            }
            self.require_same_file_version(path, version).await?;
            let before_read = output.try_clone().await.map_err(|source| local("duplicate the staged file handle", source))?.into_std().await;
            let stamp = staging.file_stamp(&before_read, version.bytes)
                .inspect_err(|_| report.destination_check_failed = true)?;
            verify_staged_bytes(&mut output, version.bytes, version.sha256)
                .await.inspect_err(|_| report.destination_check_failed = true)?;
            output.sync_all().await.map_err(|source| local("sync the verified local file", source))?;
            let file = output.into_std().await;
            drop(before_read);
            staging.verify_file_handle(&file, &stamp)
                .inspect_err(|_| report.destination_check_failed = true)?;
            staging.prepare_to_publish()?;
            let mut retries = 0;
            loop {
                if tokio::time::Instant::now() >= context.deadline {
                    return Err(Error::Timeout { operation: PUBLISH });
                }
                if context.cancelled_on().is_some_and(|cancel| *cancel.borrow()) {
                    return Err(Error::OperationWaitCancelled { operation: PUBLISH });
                }
                report.publication_entered = true;
                let Err(source) = staging.publish(destination) else {
                    break;
                };
                if matches!(&source, Error::LocalIo { source, .. } if source.kind() == io::ErrorKind::AlreadyExists) {
                    report.publication_entered = false;
                }
                let Some(delay) = windows_sharing_retry_delay(&source, retries) else {
                    return Err(source);
                };
                if tokio::time::Instant::now() + delay >= context.deadline {
                    return Err(source);
                }
                // Windows rejected this local link attempt. Keep the lease
                // and verified file open. Recheck the staged pathname
                // and identity before trying the same no-replacement link.
                report.publication_entered = false;
                retries += 1;
                tokio::time::sleep(delay).await;
                staging.verify_file_handle(&file, &stamp)
                    .inspect_err(|_| report.destination_check_failed = true)?;
            }
            drop(file);
            drop(writer);
            report.completed = Some(ResourceDownload {
                bytes: version.bytes, sha256: version.sha256, media_type, content_range: None,
            });
            Ok(())
        }).await;
        if let Some(staging) = registration {
            if report.completed.is_some() {
                report.cleanup_error = staging
                    .remove_file()
                    .and_then(|()| staging.remove_directory())
                    .err();
            } else {
                match staging.handoff() {
                    Ok(()) => report.partial = Some(staging.path.clone()),
                    Err(source) => report.cleanup_error = Some(source),
                }
            }
        }
        report.staged_bytes = staged.bytes;
        report.error = result.err();
        context.phase(OperationPhase::Finished);
        Ok(report)
    }

    async fn verified_source_version(&self, path: &ResourcePath) -> Result<SourceVersion> {
        let algorithm = ResourceChecksum::Sha256;
        let (metadata, status, body) = self.read_resource_metadata(path, Some(algorithm)).await?;
        if !metadata.is_regular_file() {
            return Err(rejected("the selected resource must be a regular file"));
        }
        let sha256 = metadata
            .checksums
            .get(algorithm.name())
            .and_then(|text| decode_sha256(text))
            .ok_or(Error::InvalidResponse {
                operation: "identify the source file by SHA-256",
                response: ResponseDiagnostic::new(status, body),
            })?;
        Ok(SourceVersion {
            bytes: metadata.size,
            sha256,
        })
    }

    async fn require_same_file_version(
        &self,
        path: &ResourcePath,
        expected: SourceVersion,
    ) -> Result<()> {
        if self.verified_source_version(path).await? != expected {
            return Err(rejected("the source file changed during the download"));
        }
        Ok(())
    }

    async fn open_verified_stream(
        &self,
        path: &ResourcePath,
        source: SourceVersion,
        range: Option<ResourceByteRange>,
        report: &mut VerifiedDownloadReport,
        context: &OperationContext,
    ) -> Result<Response> {
        self.system_status().await?;
        let mut url = self.resource_url("rest/f/api/raw", path)?;
        url.query_pairs_mut().append_pair("algo", "none");
        let remaining = context
            .deadline
            .saturating_duration_since(tokio::time::Instant::now());
        if remaining < Duration::from_millis(1) {
            return Err(Error::Timeout {
                operation: DOWNLOAD,
            });
        }
        let mut request = self
            .connection
            .authorized_request(reqwest::Method::GET, url, None)
            .timeout(remaining);
        if let Some(range) = range {
            request = request.header("Range", format!("bytes={}-{}", range.first(), range.last()));
        }
        report.data_requests += 1;
        report.resumed_range = range;
        let mut response = request
            .send()
            .await
            .map_err(|source| transport_error(DOWNLOAD, source))?;
        if !response.status().is_success() {
            return Err(
                read_refused_download(&mut response, self.connection.response_limit).await?,
            );
        }
        let content_range = response
            .headers()
            .get("content-range")
            .and_then(|value| value.to_str().ok());
        let allowed_length = if let Some(range) = range {
            let exact = format!("bytes {}-{}/{}", range.first(), range.last(), source.bytes);
            if response.status() != reqwest::StatusCode::PARTIAL_CONTENT
                || content_range != Some(exact.as_str())
            {
                return Err(rejected(
                    "the source did not return the exact verified suffix",
                ));
            }
            range.last() - range.first() + 1
        } else {
            if response.status() != reqwest::StatusCode::OK
                || response.headers().contains_key("content-range")
            {
                return Err(rejected(
                    "the source did not return a complete single-file response",
                ));
            }
            source.bytes
        };
        if response
            .content_length()
            .is_some_and(|length| length != allowed_length)
        {
            return Err(rejected(
                "the response length differs from the verified file interval",
            ));
        }
        Ok(response)
    }
}

async fn prepare_staging<F>(
    context: &OperationContext,
    retry_delay: impl Fn(&Error, usize) -> Option<Duration>,
    mut prepare: impl FnMut() -> F,
) -> Result<(DownloadStaging, File)>
where
    F: Future<Output = std::result::Result<(DownloadStaging, File), StagingSetupFailure>>,
{
    let mut attempt = 0_u16;
    loop {
        if tokio::time::Instant::now() >= context.deadline {
            return Err(Error::Timeout {
                operation: DOWNLOAD,
            });
        }
        if context
            .cancelled_on()
            .is_some_and(|cancel| *cancel.borrow())
        {
            return Err(Error::OperationWaitCancelled {
                operation: DOWNLOAD,
            });
        }
        attempt = attempt.saturating_add(1);
        let failure = match prepare().await {
            Ok((staging, file)) => {
                context.note_download_staging_ready(attempt, staging.token());
                return Ok((staging, file));
            }
            Err(failure) => failure,
        };
        let delay = retry_delay(&failure.error, usize::from(attempt - 1)).filter(|delay| {
            failure.rollback_complete && tokio::time::Instant::now() + *delay < context.deadline
        });
        context.note_download_staging_setup_failed(
            attempt,
            failure.staging_id,
            &failure.error,
            failure.rollback_complete,
            delay.is_some(),
        );
        let Some(delay) = delay else {
            return Err(failure.error);
        };
        tokio::time::sleep(delay).await;
    }
}

fn windows_sharing_retry_delay(error: &Error, retries: usize) -> Option<Duration> {
    #[cfg(windows)]
    {
        sharing_retry_delay(error, retries)
    }
    #[cfg(not(windows))]
    {
        let _ = (error, retries);
        None
    }
}

#[cfg(any(windows, test))]
fn sharing_retry_delay(error: &Error, retries: usize) -> Option<Duration> {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const DELAYS_MS: [u64; 8] = [10, 20, 40, 80, 160, 320, 640, 1000];
    if matches!(error, Error::LocalIo { source, .. }
        if source.raw_os_error() == Some(ERROR_SHARING_VIOLATION))
    {
        return DELAYS_MS.get(retries).copied().map(Duration::from_millis);
    }
    None
}

async fn read_refused_download(response: &mut Response, limit: usize) -> Result<Error> {
    let status = response.status().as_u16();
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|source| transport_error(DOWNLOAD, source))?
    {
        if chunk.len() > limit.saturating_sub(bytes.len()) {
            return Err(Error::ResponseTooLarge { limit });
        }
        bytes.extend_from_slice(&chunk);
    }
    let response = ResponseDiagnostic::new(status, bytes);
    Ok(match status {
        401 => Error::Authentication { status },
        403 => Error::AccessDenied { response },
        _ => Error::Http { response },
    })
}

async fn stream_into_file(
    response: &mut Response,
    output: &Arc<File>,
    staging: &DownloadStaging,
    staged: &mut StagedBytes,
    total: u64,
) -> Result<()> {
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|source| transport_error(DOWNLOAD, source))?
    {
        if chunk.len() as u64 > total.saturating_sub(staged.bytes) {
            return Err(rejected(
                "the source sent more bytes than the verified file interval",
            ));
        }
        for start in (0..chunk.len()).step_by(65536) {
            let end = chunk.len().min(start + 65536);
            let block = chunk.slice(start..end);
            let file = output.clone();
            let lease = staging.write_lease();
            tokio::task::spawn_blocking(move || {
                // Dropping the waiting future doesn't cancel queued filesystem I/O.
                let _lease = lease;
                (&*file).write_all(&block)
            })
            .await
            .map_err(|source| local("join the staged file write", io::Error::other(source)))?
            .map_err(|source| local("write the staged file", source))?;
            staged.bytes += (end - start) as u64;
            staged.hash.update(&chunk[start..end]);
        }
    }
    if staged.bytes != total {
        return Err(rejected(
            "the source closed before returning the verified file interval",
        ));
    }
    Ok(())
}

async fn verify_staged_bytes(
    output: &mut tokio::fs::File,
    expected_bytes: u64,
    expected_sha256: [u8; 32],
) -> Result<()> {
    let metadata = output
        .metadata()
        .await
        .map_err(|source| local("inspect the staged download", source))?;
    if metadata.len() != expected_bytes {
        return Err(rejected("the local staged file length changed"));
    }
    output
        .seek(io::SeekFrom::Start(0))
        .await
        .map_err(|source| local("rewind the staged download", source))?;
    let mut bytes_left = expected_bytes;
    let mut block = vec![0; 65536];
    let mut hash = Sha256::new();
    while bytes_left != 0 {
        let read = bytes_left.min(block.len() as u64) as usize;
        output
            .read_exact(&mut block[..read])
            .await
            .map_err(|source| local("read the staged file independently", source))?;
        hash.update(&block[..read]);
        bytes_left -= read as u64;
    }
    if <[u8; 32]>::from(hash.finalize()) != expected_sha256 {
        return Err(rejected("the local staged file SHA-256 changed"));
    }
    Ok(())
}

pub(super) fn decode_sha256(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut digest = [0; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(digest)
}

fn rejected(reason: &'static str) -> Error {
    Error::ResourceTransferRejected { reason }
}

fn local(operation: &'static str, source: io::Error) -> Error {
    Error::LocalIo { operation, source }
}

#[cfg(test)]
mod publication_tests {
    use super::*;
    use crate::{
        DownloadStagingToken, OperationDiagnosticCause, OperationDiagnosticEvent,
        OperationDiagnosticEventKind, OperationDiagnosticSnapshot, OperationDiagnostics,
        OperationOptions,
    };
    use tokio::time::Instant;

    fn can_release_staging_lock(
        snapshot: &OperationDiagnosticSnapshot,
        operation_id: u64,
        token: DownloadStagingToken,
        deadline: Instant,
        observed_at: Instant,
    ) -> bool {
        operation_id != 0
            && snapshot.operation_id == Some(operation_id)
            && observed_at < deadline
            && snapshot
                .events
                .windows(2)
                .all(|pair| pair[0].sequence < pair[1].sequence)
            && matches!(
                snapshot.events.iter().find(|event| matches!(
                    event.kind, OperationDiagnosticEventKind::DownloadStagingSetupFailed { .. }
                )),
                Some(OperationDiagnosticEvent {
                    remaining_millis: 1..,
                    kind: OperationDiagnosticEventKind::DownloadStagingSetupFailed {
                        attempt: 1,
                        staging_id: Some(observed),
                        cause: OperationDiagnosticCause::LocalIo,
                        raw_os_error: Some(32),
                        rollback_complete: true,
                        will_retry: true,
                    },
                    ..
                }) if *observed == token
            )
    }

    // This synthetic coordination test exercises the SDK contract on macOS.
    // The owned gate stands in for the original Windows handle.
    #[tokio::test(flavor = "current_thread")]
    async fn staging_failure_can_be_observed_before_releasing_the_same_operation() -> Result<()> {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("selected.bin");
        let diagnostics = OperationDiagnostics::new();
        let context = OperationOptions::new(Duration::from_secs(8))
            .with_diagnostics(diagnostics.clone())
            .start()?;
        let initial = diagnostics.snapshot();
        let operation_id = initial.operation_id.unwrap();
        assert!(initial.events.is_empty());
        let token = DownloadStagingToken::from_bytes([0x42; 16]);
        let (first_attempt, observe_failure) = tokio::sync::oneshot::channel();
        let mut first_attempt = Some(first_attempt);
        let (release, released) = tokio::sync::oneshot::channel();
        let mut released = Some(released);
        let mut attempts = 0;
        let download = prepare_staging(&context, sharing_retry_delay, || {
            attempts += 1;
            let attempt = attempts;
            if let Some(first_attempt) = first_attempt.take() {
                first_attempt.send(()).unwrap();
            }
            let released = (attempt == 2).then(|| released.take().unwrap());
            let target = &target;
            async move {
                if let Some(released) = released {
                    released
                        .await
                        .expect("the matching observer released the gate");
                    DownloadStaging::allocate(target)
                } else {
                    assert_eq!(attempt, 1);
                    Err(StagingSetupFailure {
                        error: local(DOWNLOAD, io::Error::from_raw_os_error(32)),
                        staging_id: Some(token),
                        rollback_complete: true,
                    })
                }
            }
        });
        let observer_trace = diagnostics.clone();
        let deadline = context.deadline;
        let observer = tokio::spawn(async move {
            observe_failure.await.unwrap();
            let live = observer_trace.snapshot();
            let now = Instant::now();
            let [failure] = live.events.as_slice() else {
                panic!("the first backoff must expose exactly the staging failure");
            };
            assert!(can_release_staging_lock(
                &live,
                operation_id,
                token,
                deadline,
                now
            ));
            assert!(!can_release_staging_lock(
                &live,
                operation_id + 1,
                token,
                deadline,
                now
            ));
            assert!(!can_release_staging_lock(
                &live,
                operation_id,
                DownloadStagingToken::from_bytes([0; 16]),
                deadline,
                now,
            ));
            assert!(!can_release_staging_lock(
                &live,
                operation_id,
                token,
                deadline,
                deadline
            ));
            let mut missing_token = live.clone();
            let OperationDiagnosticEventKind::DownloadStagingSetupFailed { staging_id, .. } =
                &mut missing_token.events[0].kind
            else {
                unreachable!();
            };
            *staging_id = None;
            assert!(!can_release_staging_lock(
                &missing_token,
                operation_id,
                token,
                deadline,
                now
            ));
            release.send(()).unwrap();
            failure.sequence
        });
        // The current-thread runtime lets the first attempt record its
        // failure before yielding at backoff. The next attempt waits for
        // the observer to release the gate.
        let (staging, file) = download.await?;
        let failed_at = observer.await.unwrap();
        assert_eq!(attempts, 2);
        assert_ne!(staging.token(), token);
        let done = diagnostics.snapshot();
        assert_eq!(done.operation_id, Some(operation_id));
        let [failure, ready] = done.events.as_slice() else {
            panic!("expected the first failure and the next successful staging");
        };
        assert_eq!(failure.sequence, failed_at);
        assert!(ready.sequence > failed_at);
        assert_eq!(
            ready.kind,
            OperationDiagnosticEventKind::DownloadStagingReady {
                attempt: 2,
                staging_id: staging.token(),
            }
        );
        drop(file);
        staging.remove_file()?;
        staging.remove_directory()?;
        assert!(!target.exists());
        Ok(())
    }

    // Use the same OS 32 policy with synthetic errors on macOS.
    #[tokio::test]
    async fn staging_setup_diagnostics_record_refused_retries() -> Result<()> {
        let token = DownloadStagingToken::from_bytes([0x42; 16]);
        for (error, raw_os_error, cause, rollback_complete, exceeds_deadline) in [
            (
                local(DOWNLOAD, io::Error::from_raw_os_error(32)),
                Some(32),
                OperationDiagnosticCause::LocalIo,
                false,
                false,
            ),
            (
                local(DOWNLOAD, io::Error::from_raw_os_error(5)),
                Some(5),
                OperationDiagnosticCause::LocalIo,
                true,
                false,
            ),
            (
                local(DOWNLOAD, io::Error::other("synthetic I/O failure")),
                None,
                OperationDiagnosticCause::LocalIo,
                true,
                false,
            ),
            (
                rejected("synthetic validation failure"),
                None,
                OperationDiagnosticCause::Other,
                true,
                false,
            ),
            (
                local(DOWNLOAD, io::Error::from_raw_os_error(32)),
                Some(32),
                OperationDiagnosticCause::LocalIo,
                true,
                true,
            ),
        ] {
            let diagnostics = OperationDiagnostics::new();
            let budget = Duration::from_secs(8);
            let context = OperationOptions::new(budget)
                .with_diagnostics(diagnostics.clone())
                .start()?;
            let mut error = Some(error);
            let result = prepare_staging(
                &context,
                |error, retries| {
                    sharing_retry_delay(error, retries).map(|delay| {
                        if exceeds_deadline {
                            budget
                        } else {
                            delay
                        }
                    })
                },
                || {
                    std::future::ready(Err(StagingSetupFailure {
                        error: error.take().expect("staging must be attempted only once"),
                        staging_id: Some(token),
                        rollback_complete,
                    }))
                },
            )
            .await;
            assert!(result.is_err());
            let snapshot = diagnostics.snapshot();
            let [failure] = snapshot.events.as_slice() else {
                panic!("expected exactly one staging attempt and no ready event");
            };
            assert_eq!(
                failure.kind,
                OperationDiagnosticEventKind::DownloadStagingSetupFailed {
                    attempt: 1,
                    staging_id: Some(token),
                    cause,
                    raw_os_error,
                    rollback_complete,
                    will_retry: false,
                }
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn download_staging_retries_only_a_sharing_conflict_after_rollback() -> Result<()> {
        for (raw_error, rollback_complete) in [(32, true), (32, false), (5, true)] {
            let root = tempfile::tempdir().unwrap();
            let target = root.path().join("selected.bin");
            let context = OperationOptions::new(Duration::from_secs(2)).start()?;
            let mut attempts = 0;
            let result = prepare_staging(&context, windows_sharing_retry_delay, || {
                attempts += 1;
                std::future::ready(if attempts == 1 {
                    Err(StagingSetupFailure {
                        error: local(
                            "register the private download before receiving data",
                            io::Error::from_raw_os_error(raw_error),
                        ),
                        staging_id: None,
                        rollback_complete,
                    })
                } else {
                    DownloadStaging::allocate(&target)
                })
            })
            .await;
            let retried = cfg!(windows) && raw_error == 32 && rollback_complete;
            assert_eq!(attempts, if retried { 2 } else { 1 });
            if retried {
                assert!(result.is_ok());
            } else {
                let Err(Error::LocalIo { source, .. }) = result else {
                    panic!("the original staging error must remain available");
                };
                assert_eq!(source.raw_os_error(), Some(raw_error));
            }
            assert!(!target.exists());
            eprintln!(
                "staging retry control: os_code={raw_error} rollback={rollback_complete} attempts={attempts}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn download_staging_does_not_start_after_its_deadline() -> Result<()> {
        let mut context = OperationOptions::new(Duration::from_secs(2)).start()?;
        context.deadline = tokio::time::Instant::now();
        let mut attempts = 0;
        let result = prepare_staging(&context, windows_sharing_retry_delay, || {
            attempts += 1;
            std::future::ready(Err(rejected("unexpected staging attempt").into()))
        })
        .await;
        assert_eq!(attempts, 0);
        assert!(matches!(
            result,
            Err(Error::Timeout {
                operation: DOWNLOAD
            })
        ));
        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn download_staging_does_not_retry_after_cancellation() -> Result<()> {
        let (cancel, receiver) = tokio::sync::watch::channel(false);
        let context = OperationOptions::new(Duration::from_secs(2))
            .cancel_wait_on(receiver)
            .start()?;
        let mut attempts = 0;
        let result = prepare_staging(&context, windows_sharing_retry_delay, || {
            attempts += 1;
            cancel.send_replace(true);
            std::future::ready(Err(StagingSetupFailure {
                error: local(
                    "register the private download before receiving data",
                    io::Error::from_raw_os_error(32),
                ),
                staging_id: None,
                rollback_complete: true,
            }))
        })
        .await;
        assert_eq!(attempts, 1);
        assert!(matches!(
            result,
            Err(Error::OperationWaitCancelled {
                operation: DOWNLOAD
            })
        ));
        eprintln!("staging retry control: cancelled=True attempts={attempts}");
        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn download_staging_recovers_after_a_real_sharing_conflict_releases() -> Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_WRITE,
        };

        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("selected.bin");
        let sentinel = root.path().join("ordinary.bin");
        std::fs::write(&sentinel, b"unrelated file").unwrap();
        let mut held = Some(
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(root.path())
                .unwrap(),
        );
        let context = OperationOptions::new(Duration::from_secs(10)).start()?;
        let mut attempts = 0;
        let (staging, file) = prepare_staging(&context, windows_sharing_retry_delay, || {
            attempts += 1;
            let outcome = DownloadStaging::allocate(&target);
            if attempts == 1 {
                drop(held.take());
                let Err(failure) = &outcome else {
                    panic!("the first native registration must be refused");
                };
                assert!(failure.rollback_complete);
                let Error::LocalIo { source, .. } = &failure.error else {
                    panic!("the first attempt must expose the observed Windows error");
                };
                assert_eq!(source.raw_os_error(), Some(32));
                assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
            }
            std::future::ready(outcome)
        })
        .await?;
        assert_eq!(attempts, 2);
        assert!(staging.path.is_file() && !target.exists());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"unrelated file");
        drop(file);
        staging.remove_file()?;
        staging.remove_directory()?;
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
        eprintln!("staging retry native control: os_code=32 attempts=2 private_cleanup=true");
        Ok(())
    }

    #[test]
    fn download_publication_retries_only_bounded_windows_sharing_conflicts() {
        let sharing = local(PUBLISH, io::Error::from_raw_os_error(32));
        let denied = local(PUBLISH, io::Error::from(io::ErrorKind::PermissionDenied));
        let exists = local(PUBLISH, io::Error::from(io::ErrorKind::AlreadyExists));
        assert_eq!(windows_sharing_retry_delay(&denied, 0), None);
        assert_eq!(windows_sharing_retry_delay(&exists, 0), None);
        assert_eq!(windows_sharing_retry_delay(&sharing, 8), None);
        #[cfg(windows)]
        assert_eq!(
            (0..8)
                .map(|attempt| windows_sharing_retry_delay(&sharing, attempt).unwrap())
                .sum::<Duration>(),
            Duration::from_millis(2270)
        );
        #[cfg(not(windows))]
        assert_eq!(windows_sharing_retry_delay(&sharing, 0), None);
    }
}
