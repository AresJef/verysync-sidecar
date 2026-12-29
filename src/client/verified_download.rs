//! Verified single-file downloads and explicit checkpoint recovery.

use std::{
    fs::File,
    future::Future,
    io::{self, Write},
    path::Path,
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc,
    },
    time::Duration,
};

use crate::managed::transfer_staging::checkpoint::{self, Phase, Session, BATCH_SIZE};
use crate::managed::transfer_staging::{admit_staging, discard_download_checkpoint_async};
use crate::{CheckpointIssue, DownloadCheckpoint, OperationOptions};
use reqwest::Response;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::time::Instant;

use super::{file_transfer::transfer_limit, transport_error, Client};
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
    fn validate_download(&self, destination: &Path, context: crate::ErrorContext) -> Result<()> {
        super::file_transfer::validate_destination(destination, context)?;
        if self.instance().version.version != BASELINE_ENGINE_VERSION {
            return Err(rejected(
                "the selected engine version has no verified single-file download contract",
            ));
        }
        Ok(())
    }

    async fn verified_source_version(&self, path: &ResourcePath) -> Result<SourceVersion> {
        let algorithm = ResourceChecksum::Sha256;
        let (metadata, status, body) = self.read_resource_metadata(path, Some(algorithm)).await?;
        SourceVersion::from_metadata(metadata, status, body)
    }

    async fn checkpoint_version(
        &self,
        path: &ResourcePath,
        context: &OperationContext,
    ) -> Result<SourceVersion> {
        let observed = self.observe_control_identity().await?;
        if observed.engine_version().os != self.instance().version.os {
            return Err(Error::StateChanged {
                kind: crate::ChangeKind::Configuration,
                context: crate::ErrorContext::request(
                    "verify checkpoint target",
                    crate::ErrorStage::Observe,
                ),
            });
        }
        let (metadata, status, body) = self
            .fetch_resource_metadata(
                path,
                Some(ResourceChecksum::Sha256),
                Some(remaining_budget(context)?),
            )
            .await?;
        SourceVersion::from_metadata(metadata, status, body)
    }
}

impl SourceVersion {
    fn check_limits(self, limit: u64, expected: Option<[u8; 32]>) -> Result<()> {
        if self.bytes > limit {
            return Err(transfer_limit(
                limit,
                crate::error::context!("FilesClient::download_file_and_verify", Preflight),
            ));
        }
        if expected.is_some_and(|digest| digest != self.sha256) {
            return Err(rejected(
                "the source SHA-256 differs from the expected version",
            ));
        }
        Ok(())
    }

    fn from_metadata(metadata: crate::ResourceInfo, status: u16, body: Vec<u8>) -> Result<Self> {
        let algorithm = ResourceChecksum::Sha256;
        if !metadata.is_regular_file() {
            return Err(rejected("the selected resource must be a regular file"));
        }
        let sha256 = metadata
            .checksums
            .get(algorithm.name())
            .and_then(|text| decode_sha256(text))
            .ok_or(Error::InvalidResponse {
                operation: "identify the source file by SHA-256",
                response: Some(ResponseDiagnostic::new(status, body)),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("FilesClient::download_file_and_verify", Receive),
            })?;
        Ok(SourceVersion {
            bytes: metadata.size,
            sha256,
        })
    }
}

impl Client {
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
        limit: u64,
        range: Option<ResourceByteRange>,
        report: &mut VerifiedDownloadReport,
        context: &OperationContext,
    ) -> Result<Response> {
        self.system_status().await?;
        let mut url = self.resource_url("rest/f/api/raw", path)?;
        url.query_pairs_mut().append_pair("algo", "none");
        let remaining = remaining_budget(context)?;
        let mut request = self
            .connection
            .authorized_request(reqwest::Method::GET, url, None)
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .timeout(remaining);
        if let Some(range) = range {
            request = request.header("Range", format!("bytes={}-{}", range.first(), range.last()));
        }
        report.data_requests += 1;
        report.resumed_range = range;
        crate::internal::http::begin_request();
        let response = request
            .send()
            .await
            .map_err(|source| transport_error(DOWNLOAD, source))?;
        let status = response.status().as_u16();
        crate::internal::http::note_headers(status);
        if !response.status().is_success() {
            let secrets = self.connection.preview_secrets();
            return Err(crate::internal::http::refused_download(
                DOWNLOAD,
                response,
                secrets.as_ref().map(|v| v.as_slice()),
            )
            .await?);
        }
        crate::internal::http::validate_headers(response.headers())
            .map_err(|e| e.error(DOWNLOAD, status))?;
        let mut encodings = response
            .headers()
            .get_all(reqwest::header::CONTENT_ENCODING)
            .iter();
        if let Some(encoding) = encodings.next() {
            if !encoding.as_bytes().eq_ignore_ascii_case(b"identity") || encodings.next().is_some()
            {
                return Err(Error::SafetyRejected {
                    rule: crate::SafetyRule::TransparentDecoding,
                    context: crate::error::context!(
                        "FilesClient::download_file_and_verify",
                        Receive
                    ),
                }
                .observed(Some(status), false));
            }
        }
        let allowed_length = if let Some(range) = range {
            validate_suffix(response.status(), response.headers(), range, source.bytes)?;
            range.last() - range.first() + 1
        } else {
            if response.status() != reqwest::StatusCode::OK
                || response.headers().contains_key("content-range")
            {
                return Err(super::file_transfer::rejected_response(
                    DOWNLOAD,
                    status,
                    "the source did not return a complete single-file response",
                ));
            }
            source.bytes
        };
        if range.is_none()
            && response
                .content_length()
                .is_some_and(|length| length > limit)
        {
            return Err(transfer_limit(
                limit,
                crate::error::context!("FilesClient::download_file_and_verify", Receive),
            )
            .observed(Some(status), false));
        }
        if response
            .content_length()
            .is_some_and(|length| length != allowed_length)
        {
            return Err(super::file_transfer::rejected_response(
                DOWNLOAD,
                status,
                "the response length differs from the verified file interval",
            ));
        }
        Ok(response)
    }
}
impl crate::files::FilesClient<'_> {
    /// Download one file into a new absolute path and verify it before publication.
    /// This file transfer works without the `download` feature used to prepare the engine.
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
    ///
    /// # Errors
    ///
    /// Path, engine and deadline setup can fail directly. Once setup succeeds,
    /// check `completed` and `error` in `Ok(report)`, even for an existing destination.
    /// A cleanup failure can coexist with publication. Inspect `cleanup_error`
    /// before removing any staging data.
    pub async fn download_file_and_verify(
        self,
        path: &ResourcePath,
        destination: &crate::LocalAbsolutePath,
        options: VerifiedDownloadOptions,
    ) -> Result<VerifiedDownloadReport> {
        crate::error::at_entry!("FilesClient::download_file_and_verify", async move {
            self.0.validate_resource_path(path, crate::error::context!("FilesClient::download_file_and_verify", Validate, Some("path")))?;
            let destination = destination.as_path();
            self.0.validate_download(destination, crate::error::context!("FilesClient::download_file_and_verify", Validate, Some("destination")))?;
            let context = options.operation.start()?;
            let mut report = VerifiedDownloadReport::empty();
            let mut staged = StagedBytes::default();
            let mut registration = None;
            let guard = PublicationGuard::default();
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
                let version = self.0.verified_source_version(path).await?;
                if version.bytes <= options.max_bytes {
                    report.source_sha256 = Some(version.sha256);
                }
                version.check_limits(options.max_bytes, options.expected_sha256)?;
                let (staging, file) = prepare_staging(&context, single_call_token, windows_sharing_retry_delay, || {
                    let output_path = destination.to_path_buf();
                    async move {
                        // Keep setup failures intact for rollback and retry decisions.
                        tokio::task::spawn_blocking(crate::managed::blocking_work(
                            &const { crate::ErrorLocation::new("FilesClient::download_file_and_verify", None) },
                            move || Ok(DownloadStaging::allocate_with(
                                &output_path, version.bytes, options.staging_quota, options.cleanup,
                            )),
                        ))
                        .await
                        .map_err(|source| Error::task_failed(source, crate::error::context!("FilesClient::download_file_and_verify", Persist)))??
                    }
                }).await?;
                let staging = registration.insert(Arc::new(staging));
                let writer = Arc::new(file);
                let source_file = writer.clone();
                let read_handle = blocking(move || source_file.try_clone()
                    .map_err(|source| local("duplicate the staged download handle", source))).await?;
                let mut output = tokio::fs::File::from_std(read_handle);
                let mut response = self.0.open_verified_stream(path, version, options.max_bytes, None, &mut report, &context).await?;
                let media_type = response.headers().get("content-type")
                    .and_then(|value| value.to_str().ok()).map(str::to_owned);
                let first = stream_into_file(&mut response, &writer, staging, &mut staged, version.bytes, options.max_bytes).await;
                if let Err(source) = first {
                    if !options.resume || !matches!(source, Error::Transport { .. } | Error::Timeout { .. })
                        || staged.bytes == 0 || staged.bytes >= version.bytes
                    {
                        return Err(source);
                    }
                    report.initial_error = Some(source);
                    self.0.require_same_file_version(path, version).await?;
                    verify_staged_bytes(&mut output, staged.bytes, staged.hash.clone().finalize().into())
                        .await.inspect_err(|_| report.destination_check_failed = true)?;
                    let range = ResourceByteRange::new(staged.bytes, version.bytes - 1)?;
                    let mut suffix = self.0.open_verified_stream(path, version, options.max_bytes, Some(range), &mut report, &context).await?;
                    stream_into_file(&mut suffix, &writer, staging, &mut staged, version.bytes, options.max_bytes).await?;
                }
                context.phase(OperationPhase::Verifying);
                if staged.bytes != version.bytes || <[u8; 32]>::from(staged.hash.clone().finalize()) != version.sha256 {
                    return Err(rejected("the received file does not match the selected source SHA-256"));
                }
                self.0.require_same_file_version(path, version).await?;
                let owner = staging.clone();
                let before_read = writer.clone();
                let stamp = blocking(move || owner.file_stamp(&before_read, version.bytes)).await
                    .inspect_err(|_| report.destination_check_failed = true)?;
                verify_staged_bytes(&mut output, version.bytes, version.sha256)
                    .await.inspect_err(|_| report.destination_check_failed = true)?;
                output.sync_all().await.map_err(|source| local("sync the verified local file", source))?;
                let file = output.into_std().await;
                let owner = staging.clone();
                let destination = destination.to_owned();
                let deadline = context.deadline;
                let signal = context.cancelled_on();
                let state = guard.0.clone();
                blocking(move || {
                    owner.verify_file_handle(&file, &stamp)?;
                    owner.prepare_to_publish()?;
                    let mut retries = 0;
                    loop {
                        owner.verify_file_handle(&file, &stamp)?;
                        admit_link(&state, deadline, signal.as_ref())?;
                        let Err(source) = owner.publish(&destination) else { return Ok(()) };
                        let delay = windows_sharing_retry_delay(&source, retries);
                        if delay.is_some() || matches!(&source, Error::LocalIo { source, .. } if source.kind() == io::ErrorKind::AlreadyExists) {
                            state.compare_exchange(ENTERED_PUBLISH, BEFORE_PUBLISH, Ordering::AcqRel, Ordering::Acquire)
                                .map_err(|_| Error::Cancelled { operation: PUBLISH, context:crate::error::context!("FilesClient::download_file_and_verify",Dispatch) })?;
                        }
                        let Some(delay) = delay.filter(|delay| Instant::now() + *delay < deadline) else {
                            return Err(source);
                        };
                        retries += 1;
                        std::thread::sleep(delay);
                    }
                }).await.inspect_err(|source| {
                    if matches!(source, Error::PreconditionFailed { .. }) { report.destination_check_failed = true; }
                })?;
                drop(writer);
                report.completed = Some(ResourceDownload {
                    bytes: version.bytes, sha256: version.sha256, media_type, content_range: None,
                });
                Ok(())
            }).await;
            report.publication_entered = guard.0.swap(CANCELLED, Ordering::AcqRel) == ENTERED_PUBLISH;
            if let Some(staging) = registration {
                if report.completed.is_some() {
                    report.cleanup_error = blocking(move || {
                        let owner = Arc::try_unwrap(staging)
                            .map_err(|_| rejected("download staging is still active"))?;
                        owner.remove_file()?;
                        owner.remove_directory()
                    })
                    .await
                    .err();
                } else if !report.publication_entered {
                    match blocking(move || {
                        staging.handoff()?;
                        Ok(staging.path.clone())
                    })
                    .await
                    {
                        Ok(path) => report.partial = Some(path),
                        Err(source) => report.cleanup_error = Some(source),
                    }
                }
            }
            report.staged_bytes = staged.bytes;
            report.error = result.err();
            context.phase(OperationPhase::Finished);
            Ok(report)
        }).await
    }
}

fn single_call_token((staging, _): &(DownloadStaging, File)) -> crate::DownloadStagingToken {
    staging.token()
}

async fn prepare_staging<T, F>(
    context: &OperationContext,
    token: impl Fn(&T) -> crate::DownloadStagingToken,
    retry_delay: impl Fn(&Error, usize) -> Option<Duration>,
    mut prepare: impl FnMut() -> F,
) -> Result<T>
where
    F: Future<Output = std::result::Result<T, StagingSetupFailure>>,
{
    let mut attempt = 0_u16;
    loop {
        if tokio::time::Instant::now() >= context.deadline {
            return Err(Error::Timeout {
                operation: DOWNLOAD,
                source: None,
                context: crate::error::context!("FilesClient::download_file_and_verify", Receive),
            });
        }
        if context
            .cancelled_on()
            .is_some_and(|cancel| *cancel.borrow())
        {
            return Err(Error::Cancelled {
                operation: DOWNLOAD,
                context: crate::error::context!("FilesClient::download_file_and_verify", Dispatch),
            });
        }
        attempt = attempt.saturating_add(1);
        let failure = match prepare().await {
            Ok(prepared) => {
                context.note_download_staging_ready(attempt, token(&prepared));
                return Ok(prepared);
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

#[cfg(test)]
use crate::internal::fs_safe::sharing_retry_delay;
use crate::internal::fs_safe::windows_sharing_retry_delay;
async fn stream_into_file(
    response: &mut Response,
    output: &Arc<File>,
    staging: &DownloadStaging,
    staged: &mut StagedBytes,
    total: u64,
    limit: u64,
) -> Result<()> {
    const READY_BATCH: usize = 512 * 1024;
    let mut batch = Vec::new();
    loop {
        // Never wait for another chunk while holding an unwritten prefix.
        // Flush it before reporting EOF, refusal or a transport interruption.
        let next = tokio::select! {
            biased;
            chunk = response.chunk() => Some(chunk),
            _ = std::future::ready(()), if !batch.is_empty() => None,
        };
        if let Some(Ok(Some(chunk))) = &next {
            if chunk.len() as u64 <= total - staged.bytes - batch.len() as u64 {
                let mut bytes = &chunk[..];
                while !bytes.is_empty() {
                    let count = bytes.len().min(READY_BATCH - batch.len());
                    batch.extend_from_slice(&bytes[..count]);
                    bytes = &bytes[count..];
                    if batch.len() == READY_BATCH {
                        write_ready_batch(output, staging, staged, &mut batch).await?;
                    }
                }
                continue;
            }
        }
        if matches!(next, Some(Ok(None))) {
            crate::internal::http::note_complete();
        }
        if !batch.is_empty() {
            write_ready_batch(output, staging, staged, &mut batch).await?;
        }
        match next {
            None => continue,
            Some(Ok(None)) => break,
            Some(Ok(Some(chunk)))
                if response.status() == reqwest::StatusCode::OK
                    && chunk.len() as u64 > limit.saturating_sub(staged.bytes) =>
            {
                return Err(transfer_limit(
                    limit,
                    crate::error::context!("FilesClient::download_file_and_verify", Receive),
                )
                .observed(Some(response.status().as_u16()), false));
            }
            Some(Ok(Some(_))) => {
                return Err(rejected(
                    "the source sent more bytes than the verified file interval",
                ))
            }
            Some(Err(err)) => {
                return Err(crate::internal::http::body_error(
                    DOWNLOAD,
                    err,
                    response.status().as_u16(),
                ))
            }
        }
    }
    if staged.bytes != total {
        return Err(rejected(
            "the source closed before returning the verified file interval",
        ));
    }
    Ok(())
}

async fn write_ready_batch(
    output: &Arc<File>,
    staging: &DownloadStaging,
    staged: &mut StagedBytes,
    batch: &mut Vec<u8>,
) -> Result<()> {
    let file = output.clone();
    let lease = staging.write_lease();
    let block = std::mem::take(batch);
    *batch = tokio::task::spawn_blocking(move || {
        // Dropping the waiting future doesn't cancel queued filesystem I/O.
        let _lease = lease;
        (&*file).write_all(&block)?;
        Ok::<_, io::Error>(block)
    })
    .await
    .map_err(|source| {
        Error::task_failed(
            source,
            crate::error::context!("FilesClient::download_file_and_verify", Persist),
        )
    })?
    .map_err(|source| local("write the staged file", source))?;
    staged.bytes += batch.len() as u64;
    staged.hash.update(&*batch);
    batch.clear();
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
    crate::internal::hex_digest::decode_fixed(text)
}

fn rejected(reason: &'static str) -> Error {
    Error::PreconditionFailed {
        reason,
        condition: crate::Precondition::TransferContract,
        context: crate::error::context!("FilesClient::download_file_and_verify", Preflight),
    }
}

fn local(operation: &'static str, source: io::Error) -> Error {
    Error::local_io(
        operation,
        source,
        crate::error::context!("FilesClient::download_file_and_verify", Persist),
    )
}

fn remaining_budget(context: &OperationContext) -> Result<Duration> {
    let remaining = context
        .deadline
        .saturating_duration_since(tokio::time::Instant::now());
    if remaining < Duration::from_millis(1) {
        return Err(Error::Timeout {
            operation: DOWNLOAD,
            source: None,
            context: crate::error::context!("FilesClient::download_file_and_verify", Receive),
        });
    }
    Ok(remaining)
}

fn validate_suffix(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    range: ResourceByteRange,
    total: u64,
) -> Result<()> {
    let exact = format!("bytes {}-{}/{}", range.first(), range.last(), total);
    let mut values = headers.get_all(reqwest::header::CONTENT_RANGE).iter();
    if status != reqwest::StatusCode::PARTIAL_CONTENT
        || values.next().map(|value| value.as_bytes()) != Some(exact.as_bytes())
        || values.next().is_some()
    {
        return Err(super::file_transfer::rejected_response(
            DOWNLOAD,
            status.as_u16(),
            "the source did not return the exact verified suffix",
        ));
    }
    Ok(())
}

const BEFORE_PUBLISH: u8 = 0;
const CANCELLED: u8 = 1;
const ENTERED_PUBLISH: u8 = 2;

#[derive(Default)]
struct PublicationGuard(Arc<AtomicU8>);

impl PublicationGuard {
    fn cancel(&self) -> bool {
        self.0
            .compare_exchange(
                BEFORE_PUBLISH,
                CANCELLED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    fn failure(&self, source: Error) -> Error {
        if self.cancel() {
            source
        } else {
            Error::MutationOutcomeUnknown {
                operation: PUBLISH,
                source: Box::new(source),
                context: crate::error::context!("FilesClient::download_file_and_verify", Dispatch),
            }
        }
    }
}

impl Drop for PublicationGuard {
    fn drop(&mut self) {
        // A detached blocking scan must also stop after a terminal reopen.
        self.0.store(CANCELLED, Ordering::Release);
    }
}

fn admit_link(
    state: &AtomicU8,
    deadline: Instant,
    signal: Option<&tokio::sync::watch::Receiver<bool>>,
) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(Error::Timeout {
            operation: PUBLISH,
            source: None,
            context: crate::error::context!("FilesClient::download_file_and_verify", Receive),
        });
    }
    if signal.is_some_and(|cancel| *cancel.borrow()) {
        return Err(Error::Cancelled {
            operation: PUBLISH,
            context: crate::error::context!("FilesClient::download_file_and_verify", Dispatch),
        });
    }
    enter_publication(state)
}

fn enter_publication(state: &AtomicU8) -> Result<()> {
    state
        .compare_exchange(
            BEFORE_PUBLISH,
            ENTERED_PUBLISH,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .map(|_| ())
        .map_err(|_| Error::Cancelled {
            operation: PUBLISH,
            context: crate::error::context!("FilesClient::download_file_and_verify", Dispatch),
        })
}

fn checkpoint_error(source: io::Error) -> Error {
    checkpoint::checkpoint_error("access the private download checkpoint", source)
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work).await.map_err(|source| {
        Error::task_failed(
            source,
            crate::error::context!("FilesClient::download_from_checkpoint", Persist),
        )
    })?
}

impl crate::files::FilesClient<'_> {
    /// Seal a private checkpoint for one authenticated regular file without reading its body.
    ///
    /// Use an absolute output filename in a trusted directory. Save the returned
    /// receipt privately before calling [Self::download_from_checkpoint]. The
    /// byte limit and optional expected digest apply at preparation.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible paths, `LocalIo` if staging fails or a request
    /// error if the source cannot be verified.
    pub async fn prepare_resumable_download(
        self,
        path: &ResourcePath,
        destination: &crate::LocalAbsolutePath,
        options: crate::ResumableDownloadOptions,
    ) -> Result<DownloadCheckpoint> {
        crate::error::at_entry!("FilesClient::prepare_resumable_download", async move {
            self.0.validate_resource_path(
                path,
                crate::error::context!(
                    "FilesClient::prepare_resumable_download",
                    Validate,
                    Some("path")
                ),
            )?;
            let options = options.0;
            let destination = destination.as_path();
            self.0.validate_download(
                destination,
                crate::error::context!(
                    "FilesClient::prepare_resumable_download",
                    Validate,
                    Some("destination")
                ),
            )?;
            checkpoint::parent_path(destination).map_err(checkpoint_error)?;
            let context = options.operation.start()?;
            context.phase(OperationPhase::Checking);
            let result = context
                .wait(context.deadline, DOWNLOAD, async {
                    match tokio::fs::symlink_metadata(destination).await {
                        Ok(_) => return Err(rejected("the selected output already exists")),
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                        Err(err) => {
                            return Err(local("inspect the selected download destination", err))
                        }
                    }
                    let version = self.0.checkpoint_version(path, &context).await?;
                    version.check_limits(options.max_bytes, options.expected_sha256)?;
                    let source = self.0.download_fingerprint(path);
                    prepare_staging(
                        &context,
                        DownloadCheckpoint::token,
                        windows_sharing_retry_delay,
                        || {
                            let output = destination.to_owned();
                            async move {
                                tokio::task::spawn_blocking(crate::managed::blocking_work(
                                    &const {
                                        crate::ErrorLocation::new(
                                            "FilesClient::prepare_resumable_download",
                                            None,
                                        )
                                    },
                                    move || {
                                        let _lock = admit_staging(
                                            &output,
                                            version.bytes,
                                            true,
                                            options.staging_quota,
                                            options.cleanup,
                                        )?;
                                        Ok(checkpoint::prepare(
                                            &output,
                                            version.bytes,
                                            version.sha256,
                                            options.max_bytes,
                                            source,
                                        ))
                                    },
                                ))
                                .await
                                .map_err(|source| {
                                    Error::task_failed(
                                        source,
                                        crate::error::context!(
                                            "FilesClient::prepare_resumable_download",
                                            Persist
                                        ),
                                    )
                                })??
                            }
                        },
                    )
                    .await
                })
                .await;
            context.phase(OperationPhase::Finished);
            result
        })
        .await
    }

    /// Reopen a private checkpoint and request only its missing interval.
    ///
    /// Supply the original resource and absolute destination. The client verifies
    /// the prefix, authenticates the source again and publishes without replacement.
    /// A failed attempt returns an error directly. Keep the same receipt to resume
    /// after an interruption. On [Error::MutationOutcomeUnknown], inspect the
    /// destination before any further action. A pending link is never repeated.
    /// Use [crate::discard_download_checkpoint] for remaining private staging
    /// after confirming publication or abandoning the transfer.
    ///
    /// # Errors
    ///
    /// Before publication, an unusable checkpoint returns `DownloadCheckpointRejected` and a
    /// changed source returns `DownloadSourceChanged`. If publication may have begun, preserve
    /// [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown) and verify the destination
    /// digest before retrying. After confirmed publication, inspect `report.cleanup_error`.
    pub async fn download_from_checkpoint(
        self,
        path: &ResourcePath,
        destination: &crate::LocalAbsolutePath,
        receipt: &DownloadCheckpoint,
        operation: OperationOptions,
    ) -> Result<VerifiedDownloadReport> {
        crate::error::at_entry!("FilesClient::download_from_checkpoint", async move {
            self.0.validate_resource_path(
                path,
                crate::error::context!(
                    "FilesClient::download_from_checkpoint",
                    Validate,
                    Some("path")
                ),
            )?;
            let destination = destination.as_path();
            self.0.validate_download(
                destination,
                crate::error::context!(
                    "FilesClient::download_from_checkpoint",
                    Validate,
                    Some("destination")
                ),
            )?;
            let context = operation.start()?;
            let guard = PublicationGuard::default();
            context.phase(OperationPhase::Checking);
            let result = self
                .0
                .resume_download(path, destination, receipt, &context, &guard)
                .await
                .map_err(|source| guard.failure(source));
            context.phase(OperationPhase::Finished);
            result
        })
        .await
    }
}

impl Client {
    fn download_fingerprint(&self, path: &ResourcePath) -> [u8; 32] {
        let instance = self.instance();
        checkpoint::source_fingerprint(&instance.device_id, &instance.version.os, path)
    }

    async fn check_checkpoint_source(
        &self,
        path: &ResourcePath,
        context: &OperationContext,
        session: &Session,
        receipt: &DownloadCheckpoint,
        data_requests: u32,
    ) -> Result<SourceVersion> {
        let version = self.checkpoint_version(path, context).await?;
        if (version.bytes, version.sha256) != session.expected() {
            return Err(Error::DownloadSourceChanged {
                staging_id: receipt.staging_id(),
                data_requests,
                context: crate::error::context!("FilesClient::download_from_checkpoint", Verify),
            });
        }
        Ok(version)
    }

    async fn resume_download(
        &self,
        path: &ResourcePath,
        destination: &Path,
        receipt: &DownloadCheckpoint,
        context: &OperationContext,
        guard: &PublicationGuard,
    ) -> Result<VerifiedDownloadReport> {
        let source = self.download_fingerprint(path);
        let output = destination.to_owned();
        let ticket = receipt.clone();
        let mut report = VerifiedDownloadReport::empty();
        let (mut session, version, response) = context
            .wait(context.deadline, DOWNLOAD, async {
                let state = guard.0.clone();
                let mut session =
                    checkpoint_io(context, guard, DOWNLOAD, false, move |cancelled| {
                        Session::reopen_with(
                            &output,
                            &ticket,
                            source,
                            |_| {
                                // A previous process entered publication. Mark uncertainty
                                // before examining any private leaf or hashing the prefix.
                                enter_publication(&state)
                                    .map_err(|_| io::ErrorKind::Interrupted.into())
                            },
                            cancelled,
                        )
                    })
                    .await?;
                let version = self
                    .check_checkpoint_source(path, context, &session, receipt, 0)
                    .await?;
                let session = blocking(move || {
                    session
                        .confirm_source(version.bytes, version.sha256)
                        .map_err(checkpoint_error)?;
                    Ok(session)
                })
                .await?;
                report.source_sha256 = Some(version.sha256);
                let response = if session.offset() < version.bytes {
                    let range = ResourceByteRange::new(session.offset(), version.bytes - 1)?;
                    Some(
                        self.open_verified_stream(
                            path,
                            version,
                            session.limit(),
                            Some(range),
                            &mut report,
                            context,
                        )
                        .await?,
                    )
                } else {
                    None
                };
                Ok((session, version, response))
            })
            .await?;
        let mut media_type = None;
        if let Some(mut response) = response {
            media_type = response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            session = receive_suffix(&mut response, session, context, guard).await?;
        }
        context.phase(OperationPhase::Verifying);
        context
            .wait(context.deadline, PUBLISH, async {
                let matches_source = session.digest() == version.sha256;
                let mut rescanned = false;
                if matches_source && session.phase() == Phase::Transferring {
                    (session, rescanned) =
                        checkpoint_io(context, guard, PUBLISH, false, move |cancelled| {
                            let reread = session.preflight_with(cancelled)?;
                            Ok((session, reread))
                        })
                        .await?;
                }
                // Replaying the last logged batch can require a full reread
                // after admission without a body request. Also check live drift
                // before attributing a mismatched digest to corrupt bytes.
                if report.data_requests != 0 || rescanned {
                    self.check_checkpoint_source(
                        path,
                        context,
                        &session,
                        receipt,
                        report.data_requests.into(),
                    )
                    .await?;
                }
                if !matches_source {
                    return Err(rejected(
                        "the received file does not match the selected source SHA-256",
                    ));
                }
                if session.phase() == Phase::Transferring {
                    session = publish_checkpoint(session, context, guard).await?;
                }
                blocking(move || session.finish_publication().map_err(checkpoint_error)).await?;
                Ok(())
            })
            .await?;
        report.staged_bytes = version.bytes;
        report.completed = Some(ResourceDownload {
            bytes: version.bytes,
            sha256: version.sha256,
            media_type,
            content_range: None,
        });
        Ok(cleanup_published(report, destination, receipt, context).await)
    }
}

async fn cleanup_published(
    mut report: VerifiedDownloadReport,
    destination: &Path,
    receipt: &DownloadCheckpoint,
    context: &OperationContext,
) -> VerifiedDownloadReport {
    report.cleanup_error = context
        .wait(context.deadline, PUBLISH, async {
            match discard_download_checkpoint_async(destination, receipt).await? {
                crate::DownloadStagingReclaim::Reclaimed
                | crate::DownloadStagingReclaim::Missing => Ok(()),
                crate::DownloadStagingReclaim::Preserved(_) => {
                    Err(Error::DownloadCheckpointRejected {
                        issue: CheckpointIssue::Active,
                        source: None,
                        context: crate::error::context!(
                            "FilesClient::download_from_checkpoint",
                            Preflight
                        ),
                    })
                }
            }
        })
        .await
        .err();
    report
}

// Keep the cause observed by the blocking task even if the caller resets
// its watch signal before the filesystem operation returns Interrupted.
async fn checkpoint_io<T: Send + 'static>(
    context: &OperationContext,
    guard: &PublicationGuard,
    operation: &'static str,
    flushing_cancel: bool,
    work: impl FnOnce(&dyn Fn() -> bool) -> io::Result<T> + Send + 'static,
) -> Result<T> {
    let state = guard.0.clone();
    let deadline = context.deadline;
    let signal = context.cancelled_on().filter(|_| !flushing_cancel);
    blocking(move || {
        let interruption = std::cell::Cell::new(None);
        let result = work(&|| {
            let cause = if state.load(Ordering::Acquire) == CANCELLED
                || signal.as_ref().is_some_and(|signal| *signal.borrow())
            {
                Error::Cancelled {
                    operation,
                    context: crate::error::context!(
                        "FilesClient::download_from_checkpoint",
                        Dispatch
                    ),
                }
            } else if Instant::now() >= deadline {
                Error::Timeout {
                    operation,
                    source: None,
                    context: crate::error::context!(
                        "FilesClient::download_from_checkpoint",
                        Receive
                    ),
                }
            } else {
                return false;
            };
            interruption.set(Some(cause));
            true
        });
        result.map_err(|err| match (err.kind(), interruption.take()) {
            (io::ErrorKind::Interrupted, Some(cause)) => cause,
            _ => checkpoint_error(err),
        })
    })
    .await
}

async fn publish_checkpoint(
    mut session: Session,
    context: &OperationContext,
    guard: &PublicationGuard,
) -> Result<Session> {
    let state = guard.0.clone();
    let deadline = context.deadline;
    let signal = context.cancelled_on();
    session = blocking(move || {
        if signal.is_some_and(|signal| *signal.borrow()) {
            return Err(Error::Cancelled {
                operation: PUBLISH,
                context: crate::error::context!("FilesClient::download_from_checkpoint", Dispatch),
            });
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout {
                operation: PUBLISH,
                source: None,
                context: crate::error::context!("FilesClient::download_from_checkpoint", Receive),
            });
        }
        enter_publication(&state)?;
        session.begin_publication().map_err(checkpoint_error)?;
        Ok(session)
    })
    .await?;
    let mut retries = 0;
    loop {
        let (writer, result) = blocking(move || {
            let result = session.link().map_err(checkpoint_error);
            Ok((session, result))
        })
        .await?;
        let Err(error) = result else {
            return Ok(writer);
        };
        let Some(delay) = windows_sharing_retry_delay(&error, retries)
            .filter(|delay| Instant::now() + *delay < context.deadline)
        else {
            return Err(error);
        };
        retries += 1;
        tokio::time::sleep(delay).await;
        session = writer;
    }
}

async fn commit_batch(
    mut session: Session,
    batch: Vec<u8>,
    context: &OperationContext,
    guard: &PublicationGuard,
    flushing_cancel: bool,
) -> Result<Session> {
    let deadline = context.deadline;
    let commit = checkpoint_io(
        context,
        guard,
        DOWNLOAD,
        flushing_cancel,
        move |cancelled| {
            session.commit(&batch, cancelled)?;
            Ok(session)
        },
    );
    if flushing_cancel {
        // The signal stopped the network read. Allow this one pending batch
        // through, still subject to the hard deadline and future drop.
        tokio::time::timeout_at(deadline, commit)
            .await
            .map_err(|_| Error::Timeout {
                operation: DOWNLOAD,
                source: None,
                context: crate::error::context!("FilesClient::download_from_checkpoint", Receive),
            })?
    } else {
        context.wait(deadline, DOWNLOAD, commit).await
    }
}

async fn flush_interrupted(
    session: Session,
    batch: Vec<u8>,
    context: &OperationContext,
    guard: &PublicationGuard,
    error: &Error,
) -> Result<()> {
    let cancelled = matches!(error, Error::Cancelled { .. });
    if !batch.is_empty()
        && Instant::now() < context.deadline
        && (cancelled || matches!(error, Error::Transport { .. } | Error::Timeout { .. }))
    {
        commit_batch(session, batch, context, guard, cancelled).await?;
    }
    Ok(())
}

async fn receive_suffix(
    response: &mut Response,
    mut session: Session,
    context: &OperationContext,
    guard: &PublicationGuard,
) -> Result<Session> {
    let total = session.expected().0;
    let mut batch = Vec::new();
    // Reserve at most a tenth of the starting budget for the final disk sync.
    let reserve = (context.deadline.saturating_duration_since(Instant::now()) / 10)
        .min(Duration::from_millis(250));
    loop {
        let read_until = if batch.is_empty() {
            context.deadline
        } else {
            context.deadline - reserve
        };
        let next = context
            .wait(read_until, DOWNLOAD, async {
                crate::internal::http::note_headers(response.status().as_u16());
                response.chunk().await.map_err(|err| {
                    crate::internal::http::body_error(DOWNLOAD, err, response.status().as_u16())
                })
            })
            .await;
        let chunk = match next {
            Ok(Some(chunk)) => chunk,
            Ok(None) => {
                if !batch.is_empty() {
                    session = commit_batch(session, batch, context, guard, false).await?;
                }
                if session.offset() != total {
                    return Err(rejected(
                        "the source closed before returning the verified file interval",
                    ));
                }
                return Ok(session);
            }
            Err(error) => {
                let error = error.observed(Some(response.status().as_u16()), false);
                flush_interrupted(session, batch, context, guard, &error).await?;
                return Err(error);
            }
        };
        // A checkpoint always receives an exact 206 suffix. Extra data is a
        // range violation even when the configured limit equals the file size.
        if total
            .checked_sub(session.offset())
            .and_then(|n| n.checked_sub(batch.len() as u64))
            .is_none_or(|left| chunk.len() as u64 > left)
        {
            return Err(rejected(
                "the source sent more bytes than the verified file interval",
            ));
        }
        let mut bytes = &chunk[..];
        while !bytes.is_empty() {
            let count = bytes.len().min(BATCH_SIZE - batch.len());
            batch.extend_from_slice(&bytes[..count]);
            bytes = &bytes[count..];
            // Persist full batches immediately, even at the expected length.
            // Only a subsequent clean EOF can complete this response.
            if batch.len() == BATCH_SIZE {
                session = commit_batch(session, batch, context, guard, false).await?;
                batch = Vec::new();
            }
        }
    }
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

    #[tokio::test]
    async fn full_final_batch_is_durable_before_http_termination() -> Result<()> {
        use tokio::{io::AsyncWriteExt, time::timeout};

        enum Ending {
            DropBeforeEof,
            ExtraByte,
            Disconnect,
            Complete,
        }

        let client = crate::client::management_builder()
            .no_proxy()
            .build()
            .unwrap();
        let data = vec![0x5a; BATCH_SIZE];
        let digest = Sha256::digest(&data).into();
        let source = [7; 32];
        for ending in [
            Ending::DropBeforeEof,
            Ending::ExtraByte,
            Ending::Disconnect,
            Ending::Complete,
        ] {
            let root = tempfile::tempdir().unwrap();
            let output = root.path().join("output");
            let receipt = checkpoint::prepare(
                &output,
                BATCH_SIZE as u64,
                digest,
                BATCH_SIZE as u64,
                source,
            )
            .map_err(|failure| failure.error)?;
            let mut session =
                Session::reopen_with(&output, &receipt, source, |_| Ok(()), || false).unwrap();
            session.confirm_source(BATCH_SIZE as u64, digest).unwrap();
            let context =
                OperationOptions::new(crate::NonZeroTimeout::new(Duration::from_secs(30)).unwrap())
                    .start()?;
            let guard = PublicationGuard::default();
            let listener = crate::internal::test_net::bind_loopback_excluding_default_async()
                .await
                .unwrap();
            let url = format!("http://{}/", listener.local_addr().unwrap());
            let serve = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    assert!(request.len() < 8192);
                    request.push(socket.read_u8().await.unwrap());
                }
                let header = format!("HTTP/1.1 206 Partial Content\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{BATCH_SIZE:x}\r\n");
                socket.write_all(header.as_bytes()).await.unwrap();
                socket.write_all(&data).await.unwrap();
                socket.write_all(b"\r\n").await.unwrap();
                socket
            };
            let receive = async {
                let mut response = client.get(url).send().await.unwrap();
                receive_suffix(&mut response, session, &context, &guard).await
            };
            let mut receive = Box::pin(receive);
            // Hold the terminal chunk until the full payload has reached disk.
            // This deadline precedes the receiver's partial-batch flush window.
            let payload = root
                .path()
                .join(format!(
                    ".verysync-download-{}",
                    receipt.staging_id().as_str()
                ))
                .join("download.part");
            let mut socket = timeout(Duration::from_secs(10), async {
                tokio::select! {
                    _ = &mut receive => panic!("receiver returned before the response ended"),
                    socket = async {
                        let socket = serve.await;
                        while tokio::fs::metadata(&payload).await.unwrap().len() != BATCH_SIZE as u64 {
                            tokio::task::yield_now().await;
                        }
                        socket
                    } => socket,
                }
            }).await.expect("full batch must reach disk without a terminal chunk");
            match ending {
                Ending::DropBeforeEof => drop(receive),
                Ending::ExtraByte => {
                    socket.write_all(b"1\r\nx\r\n0\r\n\r\n").await.unwrap();
                    assert!(matches!(
                        receive.await,
                        Err(Error::PreconditionFailed {
                            reason: "the source sent more bytes than the verified file interval",
                            ..
                        })
                    ));
                }
                Ending::Disconnect => {
                    socket.shutdown().await.unwrap();
                    assert!(matches!(receive.await, Err(Error::Transport { .. })));
                }
                Ending::Complete => {
                    socket.write_all(b"0\r\n\r\n").await.unwrap();
                    assert_eq!(receive.await?.offset(), BATCH_SIZE as u64);
                }
            }
            drop(socket);
            // A dropped waiter can leave the final sync holding the lease.
            let reopened = timeout(Duration::from_secs(5), async {
                loop {
                    match Session::reopen_with(&output, &receipt, source, |_| Ok(()), || false)
                        .map_err(checkpoint_error)
                    {
                        Err(Error::DownloadCheckpointRejected {
                            issue: CheckpointIssue::Active,
                            ..
                        }) => tokio::task::yield_now().await,
                        result => break result,
                    }
                }
            })
            .await
            .expect("last writer must release the checkpoint")?;
            assert_eq!(reopened.phase(), Phase::Transferring);
            assert_eq!(reopened.offset(), BATCH_SIZE as u64);
            assert_eq!(reopened.digest(), digest);
            assert!(!output.exists());
            drop(reopened);
            assert_eq!(
                crate::discard_download_checkpoint(
                    crate::LocalAbsolutePath::parse(&output)?,
                    &receipt
                )
                .await?,
                crate::DownloadStagingReclaim::Reclaimed
            );
        }
        Ok(())
    }

    #[test]
    fn link_admission_checks_time_signal_and_future_drop_inside_the_worker() {
        let guard = PublicationGuard::default();
        let deadline = Instant::now() + Duration::from_secs(10);
        assert!(matches!(
            admit_link(&guard.0, Instant::now(), None),
            Err(Error::Timeout { .. })
        ));
        let (_, signal) = tokio::sync::watch::channel(true);
        assert!(matches!(
            admit_link(&guard.0, deadline, Some(&signal)),
            Err(Error::Cancelled { .. })
        ));
        let state = guard.0.clone();
        drop(guard);
        assert!(matches!(
            admit_link(&state, deadline, None),
            Err(Error::Cancelled { .. })
        ));
    }

    #[test]
    fn publication_gate_has_one_winner_even_after_drop() {
        let guard = PublicationGuard::default();
        let queued = guard.0.clone();
        drop(guard);
        assert!(matches!(
            enter_publication(&queued),
            Err(Error::Cancelled { .. })
        ));
        assert_eq!(queued.load(Ordering::Acquire), CANCELLED);

        let guard = PublicationGuard::default();
        let timeout = Error::Timeout {
            operation: PUBLISH,
            source: None,
            context: crate::error::context!("FilesClient::download_from_checkpoint", Receive),
        };
        assert!(matches!(guard.failure(timeout), Error::Timeout { .. }));
        assert!(enter_publication(&guard.0).is_err());

        let guard = PublicationGuard::default();
        enter_publication(&guard.0).unwrap();
        let cancelled = Error::Cancelled {
            operation: PUBLISH,
            context: crate::error::context!("FilesClient::download_from_checkpoint", Dispatch),
        };
        assert!(
            matches!(guard.failure(cancelled), Error::MutationOutcomeUnknown { source, .. }
            if matches!(*source, Error::Cancelled { .. }))
        );
        assert_eq!(guard.0.load(Ordering::Acquire), ENTERED_PUBLISH);
    }

    #[test]
    fn suffix_requires_one_exact_content_range_and_partial_status() {
        use reqwest::{
            header::{HeaderMap, CONTENT_RANGE},
            StatusCode,
        };
        let range = ResourceByteRange::new(3, 7).unwrap();
        let mut headers = HeaderMap::new();
        let partial = StatusCode::PARTIAL_CONTENT;
        assert!(validate_suffix(partial, &headers, range, 8).is_err());
        for invalid in ["bytes 2-7/8", "bytes 3-6/8", "bytes 3-7/9", "bytes 3-7/*"] {
            headers.insert(CONTENT_RANGE, invalid.parse().unwrap());
            let error = validate_suffix(partial, &headers, range, 8).unwrap_err();
            assert_eq!(error.stage(), crate::ErrorStage::Receive);
            assert_eq!(
                error.reply(),
                Some(crate::OperationReply::HttpHeaders { status: 206 })
            );
        }
        headers.insert(CONTENT_RANGE, "bytes 3-7/8".parse().unwrap());
        validate_suffix(partial, &headers, range, 8).unwrap();
        for status in [StatusCode::OK, StatusCode::RANGE_NOT_SATISFIABLE] {
            assert!(validate_suffix(status, &headers, range, 8).is_err());
        }
        headers.append(CONTENT_RANGE, "bytes 3-7/8".parse().unwrap());
        assert!(validate_suffix(partial, &headers, range, 8).is_err());
    }

    #[test]
    fn checkpoint_rejections_remain_distinct_from_os_errors() {
        use CheckpointIssue::*;
        for expected in [Missing, Active, Mismatch, Invalid] {
            assert!(
                matches!(checkpoint_error(checkpoint::failure(expected,None)),
                Error::DownloadCheckpointRejected { issue: reason, .. } if reason == expected)
            );
        }
        assert!(matches!(checkpoint_error(io::Error::from_raw_os_error(32)),
            Error::LocalIo { source, .. } if source.raw_os_error() == Some(32)));
    }

    #[tokio::test]
    async fn cancellation_and_timeout_flush_short_batches_for_reopen() -> Result<()> {
        let root = tempfile::tempdir().unwrap();
        let output = root.path().join("output");
        let source = [4; 32];
        let digest = Sha256::digest(b"abcdef").into();
        let receipt =
            checkpoint::prepare(&output, 6, digest, 6, source).map_err(|failure| failure.error)?;
        let mut session =
            Session::reopen_with(&output, &receipt, source, |_| Ok(()), || false).unwrap();
        session.confirm_source(6, digest).unwrap();
        let (_sender, signal) = tokio::sync::watch::channel(true);
        let context =
            OperationOptions::new(crate::NonZeroTimeout::new(Duration::from_secs(5)).unwrap())
                .cancel_wait_on(signal)
                .start()?;
        let guard = PublicationGuard::default();
        flush_interrupted(
            session,
            b"abc".to_vec(),
            &context,
            &guard,
            &Error::Cancelled {
                operation: DOWNLOAD,
                context: crate::error::context!("FilesClient::download_from_checkpoint", Dispatch),
            },
        )
        .await?;
        let session =
            Session::reopen_with(&output, &receipt, source, |_| Ok(()), || false).unwrap();
        assert_eq!(session.offset(), 3);
        assert_eq!(session.digest(), <[u8; 32]>::from(Sha256::digest(b"abc")));
        let mut session = session;
        session.confirm_source(6, digest).unwrap();
        let context =
            OperationOptions::new(crate::NonZeroTimeout::new(Duration::from_secs(5)).unwrap())
                .start()?;
        flush_interrupted(
            session,
            b"d".to_vec(),
            &context,
            &guard,
            &Error::Timeout {
                operation: DOWNLOAD,
                source: None,
                context: crate::error::context!("FilesClient::download_from_checkpoint", Receive),
            },
        )
        .await?;
        let session =
            Session::reopen_with(&output, &receipt, source, |_| Ok(()), || false).unwrap();
        assert_eq!(session.offset(), 4);
        assert_eq!(session.digest(), <[u8; 32]>::from(Sha256::digest(b"abcd")));
        drop(session);
        assert!(!output.exists());
        assert_eq!(
            crate::discard_download_checkpoint(crate::LocalAbsolutePath::parse(&output)?, &receipt)
                .await?,
            crate::DownloadStagingReclaim::Reclaimed
        );
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_preflight_leaves_the_checkpoint_writable() -> Result<()> {
        let root = tempfile::tempdir().unwrap();
        let output = root.path().join("output");
        let source = [8; 32];
        let digest = Sha256::digest([]).into();
        let receipt =
            checkpoint::prepare(&output, 0, digest, 1, source).map_err(|failure| failure.error)?;
        let mut session =
            Session::reopen_with(&output, &receipt, source, |_| Ok(()), || false).unwrap();
        session.confirm_source(0, digest).unwrap();
        let context =
            OperationOptions::new(crate::NonZeroTimeout::new(Duration::from_secs(5)).unwrap())
                .start()?;
        let guard = PublicationGuard::default();
        session.preflight_with(|| false).unwrap();
        assert!(guard.cancel());
        assert!(matches!(
            publish_checkpoint(session, &context, &guard).await,
            Err(Error::Cancelled { .. })
        ));
        assert!(!output.exists());
        let session =
            Session::reopen_with(&output, &receipt, source, |_| Ok(()), || false).unwrap();
        assert_eq!(session.phase(), Phase::Transferring);
        drop(session);
        assert_eq!(
            crate::discard_download_checkpoint(crate::LocalAbsolutePath::parse(&output)?, &receipt)
                .await?,
            crate::DownloadStagingReclaim::Reclaimed
        );
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_checkpoint_reads_release_the_writer_and_keep_the_cause() -> Result<()> {
        let source = [8; 32];
        let digest = Sha256::digest(b"data").into();
        for cancel in [true, false] {
            let root = tempfile::tempdir().unwrap();
            let output = root.path().join("output");
            let receipt = checkpoint::prepare(&output, 4, digest, 4, source)
                .map_err(|failure| failure.error)?;
            let mut writer =
                Session::reopen_with(&output, &receipt, source, |_| Ok(()), || false).unwrap();
            writer.confirm_source(4, digest).unwrap();
            writer.commit(b"data", || false).unwrap();
            let (_sender, signal) = tokio::sync::watch::channel(cancel);
            let mut context =
                OperationOptions::new(crate::NonZeroTimeout::new(Duration::from_secs(5)).unwrap())
                    .cancel_wait_on(signal)
                    .start()?;
            if !cancel {
                context.deadline = Instant::now();
            }
            let guard = PublicationGuard::default();
            let verify = checkpoint_io(&context, &guard, PUBLISH, false, move |stop| {
                writer.preflight_with(stop).map(drop)
            })
            .await;
            let ticket = receipt.clone();
            let path = output.clone();
            let reopen = checkpoint_io(&context, &guard, DOWNLOAD, false, move |stop| {
                Session::reopen_with(&path, &ticket, source, |_| Ok(()), stop).map(drop)
            })
            .await;
            for result in [verify, reopen] {
                if cancel {
                    assert!(matches!(result, Err(Error::Cancelled { .. })));
                } else {
                    assert!(matches!(result, Err(Error::Timeout { .. })));
                }
            }
            assert_eq!(
                crate::discard_download_checkpoint(
                    crate::LocalAbsolutePath::parse(&output)?,
                    &receipt
                )
                .await?,
                crate::DownloadStagingReclaim::Reclaimed
            );
            assert!(!output.exists());
        }
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_cleanup_preserves_confirmed_publication() -> Result<()> {
        let source = [8; 32];
        let digest = Sha256::digest([]).into();
        for cancel in [true, false] {
            let root = tempfile::tempdir().unwrap();
            let output = root.path().join("output");
            let receipt = checkpoint::prepare(&output, 0, digest, 1, source)
                .map_err(|failure| failure.error)?;
            let mut writer =
                Session::reopen_with(&output, &receipt, source, |_| Ok(()), || false).unwrap();
            writer.confirm_source(0, digest).unwrap();
            writer.preflight_with(|| false).unwrap();
            writer.begin_publication().unwrap();
            writer.link().unwrap();
            writer.finish_publication().unwrap();
            let mut report = VerifiedDownloadReport::empty();
            report.completed = Some(ResourceDownload {
                bytes: 0,
                sha256: digest,
                media_type: None,
                content_range: None,
            });
            let (_sender, signal) = tokio::sync::watch::channel(cancel);
            let mut context =
                OperationOptions::new(crate::NonZeroTimeout::new(Duration::from_secs(5)).unwrap())
                    .cancel_wait_on(signal)
                    .start()?;
            if !cancel {
                context.deadline = Instant::now();
            }
            let report = cleanup_published(report, &output, &receipt, &context).await;
            assert_eq!(report.completion(), crate::OperationCompletion::Completed);
            assert!(report.error.is_none());
            if cancel {
                assert!(matches!(
                    report.cleanup_error,
                    Some(Error::Cancelled { .. })
                ));
            } else {
                assert!(matches!(report.cleanup_error, Some(Error::Timeout { .. })));
            }
            assert_eq!(
                crate::discard_download_checkpoint(
                    crate::LocalAbsolutePath::parse(&output)?,
                    &receipt
                )
                .await?,
                crate::DownloadStagingReclaim::Reclaimed
            );
            assert_eq!(std::fs::read(output).unwrap(), b"");
        }
        Ok(())
    }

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
        let context =
            OperationOptions::new(crate::NonZeroTimeout::new(Duration::from_secs(8)).unwrap())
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
        let download = prepare_staging(&context, single_call_token, sharing_retry_delay, || {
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
            let context = OperationOptions::new(crate::NonZeroTimeout::new(budget).unwrap())
                .with_diagnostics(diagnostics.clone())
                .start()?;
            let mut error = Some(error);
            let result = prepare_staging(
                &context,
                single_call_token,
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
            let context =
                OperationOptions::new(crate::NonZeroTimeout::new(Duration::from_secs(2)).unwrap())
                    .start()?;
            let mut attempts = 0;
            let result = prepare_staging(
                &context,
                single_call_token,
                windows_sharing_retry_delay,
                || {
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
                },
            )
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
        let mut context =
            OperationOptions::new(crate::NonZeroTimeout::new(Duration::from_secs(2)).unwrap())
                .start()?;
        context.deadline = tokio::time::Instant::now();
        let mut attempts = 0;
        let result = prepare_staging(
            &context,
            single_call_token,
            windows_sharing_retry_delay,
            || {
                attempts += 1;
                std::future::ready(Err(rejected("unexpected staging attempt").into()))
            },
        )
        .await;
        assert_eq!(attempts, 0);
        assert!(matches!(
            result,
            Err(Error::Timeout {
                operation: DOWNLOAD,
                ..
            })
        ));
        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn download_staging_does_not_retry_after_cancellation() -> Result<()> {
        let (cancel, receiver) = tokio::sync::watch::channel(false);
        let context =
            OperationOptions::new(crate::NonZeroTimeout::new(Duration::from_secs(2)).unwrap())
                .cancel_wait_on(receiver)
                .start()?;
        let mut attempts = 0;
        let result = prepare_staging(
            &context,
            single_call_token,
            windows_sharing_retry_delay,
            || {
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
            },
        )
        .await;
        assert_eq!(attempts, 1);
        assert!(matches!(
            result,
            Err(Error::Cancelled {
                operation: DOWNLOAD,
                ..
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
            FILE_ADD_FILE, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE,
        };

        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("selected.bin");
        let sentinel = root.path().join("ordinary.bin");
        std::fs::write(&sentinel, b"unrelated file").unwrap();
        let mut held = Some(
            std::fs::OpenOptions::new()
                // Inventory shares writes, but registration shares only reads.
                .access_mode(FILE_ADD_FILE)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(root.path())
                .unwrap(),
        );
        let context =
            OperationOptions::new(crate::NonZeroTimeout::new(Duration::from_secs(10)).unwrap())
                .start()?;
        let mut attempts = 0;
        let (staging, file) = prepare_staging(
            &context,
            single_call_token,
            windows_sharing_retry_delay,
            || {
                attempts += 1;
                let outcome = DownloadStaging::allocate(&target);
                if attempts == 1 {
                    drop(held.take());
                    let Err(failure) = &outcome else {
                        panic!("the first native registration must be refused");
                    };
                    assert!(failure.rollback_complete);
                    let Error::LocalIo {
                        operation, source, ..
                    } = &failure.error
                    else {
                        panic!("the first attempt must expose the observed Windows error");
                    };
                    assert_eq!(
                        *operation,
                        "register the private download before receiving data"
                    );
                    assert_eq!(source.raw_os_error(), Some(32));
                    let remaining = std::fs::read_dir(root.path())
                        .unwrap()
                        .map(|entry| entry.unwrap().path())
                        .collect::<Vec<_>>();
                    assert_eq!(remaining, std::slice::from_ref(&sentinel));
                }
                std::future::ready(outcome)
            },
        )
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
            Duration::from_millis(2385)
        );
        #[cfg(not(windows))]
        assert_eq!(windows_sharing_retry_delay(&sharing, 0), None);
    }
}
