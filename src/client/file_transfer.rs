//! Payload streaming with explicit local destinations and finite bounds.
use super::{
    mutation_error, transport_error, verified_download::decode_sha256, workflow_write_result,
    Client,
};
use crate::managed::transfer_staging::DirectOutput;
use crate::{
    Error, OperationOptions, OperationPhase, RelativeSubpath, ResourceArchiveFormat,
    ResourceByteRange, ResourceChecksum, ResourceDownload, ResourcePath, ResourceTransferOptions,
    ResourceUpload, ResourceUploadConflict, ResponseDiagnostic, Result, VerifiedUploadOutcome,
    VerifiedUploadReport,
};
use sha2::{Digest, Sha256};
use std::{path::Path, time::Duration};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

pub(super) fn transfer_limit(limit: u64, context: crate::ErrorContext) -> Error {
    Error::LimitExceeded {
        resource: crate::LimitResource::TransferBytes,
        limit: usize::try_from(limit).unwrap_or(usize::MAX),
        context,
    }
}

pub(super) fn rejected_response(
    operation: &'static str,
    status: u16,
    reason: &'static str,
) -> Error {
    Error::PreconditionFailed {
        reason,
        condition: crate::Precondition::TransferContract,
        context: crate::ErrorContext::request(operation, crate::ErrorStage::Receive),
    }
    .observed(Some(status), false)
}

async fn output_io<T: Send + 'static>(
    work: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|source| {
            Error::task_failed(
                source,
                crate::error::context!("FilesClient::download_resource", Persist),
            )
        })?
        .map_err(|e| local("write or clean up the resource output", e))
}

async fn write_direct_batch(
    output: &mut Option<DirectOutput>,
    batch: &mut Vec<u8>,
    bytes: &mut u64,
    hash: &mut Sha256,
) -> Result<()> {
    let mut owner = output
        .take()
        .ok_or_else(|| rejected("missing resource output owner"))?;
    let block = std::mem::take(batch);
    let (owner, block) = output_io(move || {
        owner.write(&block)?;
        Ok((owner, block))
    })
    .await?;
    *output = Some(owner);
    *bytes += block.len() as u64;
    hash.update(&block);
    *batch = block;
    batch.clear();
    Ok(())
}

async fn finish_output(output: Option<DirectOutput>, received: Result<()>) -> Result<()> {
    let Some(mut owner) = output else {
        return received;
    };
    if let Err(primary) = received {
        return match output_io(move || owner.discard()).await {
            Ok(()) => Err(primary),
            Err(cleanup) => Err(primary.secondary(Some(cleanup))),
        };
    }
    output_io(move || owner.flush()).await?.finish();
    Ok(())
}

impl Client {
    async fn download_resource_url(
        &self,
        url: url::Url,
        destination: &Path,
        range: Option<ResourceByteRange>,
        archive: Option<ResourceArchiveFormat>,
        options: &ResourceTransferOptions,
    ) -> Result<ResourceDownload> {
        let operation = "download file resource";
        within(options.deadline, operation, async {
            self.system_status().await?;
            let mut request = self
                .connection
                .http
                .get(url)
                .header("X-API-Key", self.connection.key.header())
                .timeout(options.deadline);
            if let Some(range) = range {
                request = request.header("Range", format!("bytes={}-{}", range.first, range.last));
            }
            crate::internal::http::begin_request();
            let mut response = request
                .send()
                .await
                .map_err(|e| transport_error(operation, e))?;
            let status = response.status().as_u16();
            crate::internal::http::note_headers(status);
            if !(200..300).contains(&status) {
                let secrets = self.connection.preview_secrets();
                return Err(crate::internal::http::refused_download(
                    operation,
                    response,
                    secrets.as_ref().map(|v| v.as_slice()),
                )
                .await?);
            }
            crate::internal::http::validate_headers(response.headers())
                .map_err(|e| e.error(operation, status))?;
            let media_type = response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let content_range = response
                .headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let expected = match range {
                Some(range) => {
                    let prefix = format!("bytes {}-{}/", range.first, range.last);
                    let total = content_range
                        .as_deref()
                        .and_then(|value| value.strip_prefix(&prefix))
                        .and_then(|value| value.parse::<u64>().ok());
                    if status != 206 || total.is_none_or(|total| total <= range.last) {
                        return Err(rejected_response(
                            operation,
                            status,
                            "server did not return the exact requested byte interval",
                        ));
                    }
                    Some(range.last - range.first + 1)
                }
                None if status == 200
                    && (archive.is_some() || !response.headers().contains_key("content-range")) =>
                {
                    response.content_length()
                }
                None => {
                    return Err(rejected_response(
                        operation,
                        status,
                        "unexpected partial resource response",
                    ))
                }
            };
            if let Some(format) = archive {
                if media_type.as_deref().is_none_or(|m| {
                    !m.split(';')
                        .next()
                        .is_some_and(|v| v.trim().eq_ignore_ascii_case(format.media_type()))
                }) {
                    return Err(rejected_response(
                        operation,
                        status,
                        "server did not return the selected native archive media type",
                    ));
                }
            }
            if expected.is_some_and(|bytes| bytes > options.max_bytes) {
                return Err(transfer_limit(
                    options.max_bytes,
                    crate::ErrorContext::request("download resource", crate::ErrorStage::Receive),
                )
                .observed(Some(status), false));
            }
            if range.is_some()
                && response
                    .content_length()
                    .is_some_and(|length| Some(length) != expected)
            {
                return Err(rejected_response(
                    operation,
                    status,
                    "Content-Length contradicts the requested byte interval",
                ));
            }
            let path = destination.to_owned();
            let mut output = Some(output_io(move || DirectOutput::create(path)).await?);
            let mut bytes = 0u64;
            let mut hash = Sha256::new();
            let received = async {
                const READY_BATCH: usize = 512 * 1024;
                let batch_cap = usize::try_from(
                    expected.map_or(options.max_bytes, |len| len.min(options.max_bytes)),
                )
                .unwrap_or(READY_BATCH)
                .clamp(1, READY_BATCH);
                let mut batch = Vec::new();
                loop {
                    // Write an accepted prefix before waiting for more network data.
                    let next = tokio::select! {
                        biased;
                        chunk = response.chunk() => Some(chunk),
                        _ = std::future::ready(()), if !batch.is_empty() => None,
                    };
                    if let Some(Ok(Some(chunk))) = &next {
                        let accepted = bytes.saturating_add(batch.len() as u64);
                        if chunk.len() as u64 <= options.max_bytes.saturating_sub(accepted) {
                            let mut remaining = &chunk[..];
                            while !remaining.is_empty() {
                                let count = remaining.len().min(batch_cap - batch.len());
                                let needed = batch.len() + count;
                                if needed > batch.capacity() {
                                    // Reserve once for known lengths. Grow unknown bodies only
                                    // as data arrives, without rounding past the batch limit.
                                    let target = if expected.is_some() {
                                        batch_cap
                                    } else {
                                        batch
                                            .capacity()
                                            .saturating_mul(2)
                                            .max(needed)
                                            .min(batch_cap)
                                    };
                                    batch.reserve_exact(target - batch.len());
                                }
                                batch.extend_from_slice(&remaining[..count]);
                                remaining = &remaining[count..];
                                if batch.len() == batch_cap {
                                    write_direct_batch(
                                        &mut output,
                                        &mut batch,
                                        &mut bytes,
                                        &mut hash,
                                    )
                                    .await?;
                                }
                            }
                            continue;
                        }
                    }
                    if !batch.is_empty() {
                        write_direct_batch(&mut output, &mut batch, &mut bytes, &mut hash).await?;
                    }
                    match next {
                        None => continue,
                        Some(Ok(None)) => break,
                        Some(Ok(Some(_))) => {
                            return Err(transfer_limit(
                                options.max_bytes,
                                crate::ErrorContext::request(
                                    "download resource",
                                    crate::ErrorStage::Receive,
                                ),
                            )
                            .observed(Some(status), false));
                        }
                        Some(Err(err)) => {
                            return Err(crate::internal::http::body_error(operation, err, status));
                        }
                    }
                }
                crate::internal::http::note_complete();
                if expected.is_some_and(|length| length != bytes) {
                    return Err(rejected(
                        "resource body length differs from the announced interval",
                    ));
                }
                Ok::<(), Error>(())
            }
            .await;
            finish_output(output, received).await?;
            Ok(ResourceDownload {
                bytes,
                sha256: hash.finalize().into(),
                media_type,
                content_range,
            })
        })
        .await
    }

    async fn read_upload_target(&self, path: &ResourcePath) -> Result<ObservedUploadTarget> {
        let algorithm = ResourceChecksum::Sha256;
        let (info, status, body) = match self.read_resource_metadata(path, Some(algorithm)).await {
            Ok(response) => response,
            Err(Error::Http { response, .. }) if response.status() == 404 => {
                return Ok(ObservedUploadTarget::Absent)
            }
            Err(source) => return Err(source),
        };
        if info.is_dir {
            return Ok(ObservedUploadTarget::Directory);
        }
        let sha256 = info
            .checksums
            .get(algorithm.name())
            .and_then(|value| decode_sha256(value))
            .ok_or(Error::InvalidResponse {
                operation: "read the destination SHA-256",
                response: Some(ResponseDiagnostic::new(status, body)),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("FilesClient::upload_file_and_verify", Receive),
            })?;
        Ok(ObservedUploadTarget::File(ResourceUpload {
            bytes: info.size,
            sha256,
        }))
    }
}
impl crate::files::FilesClient<'_> {
    /// Stream a remote file (or explicitly selected finite range) into a NEW
    /// absolute local file. Existing files/symlinks are refused by create_new;
    /// no Content-Disposition filename is used. Failures and cancellation
    /// trigger best-effort cleanup. Unix preserves partial files in shared directories or when
    /// ownership changes. Use download_file_and_verify for atomic publication.
    /// With the fixed engine, a complete download disables directory archiving
    /// on the streaming request itself. Use the explicit archive methods for
    /// directories or selections.
    /// An accepted write settles before cancellation cleanup.
    /// Pass `None` for the entire file or `Some(range)` for inclusive zero-based offsets.
    ///
    /// # Errors
    ///
    /// Returns `LocalIo` if the local file cannot be accessed, `LimitExceeded` above the transfer
    /// budget or a request error if the transfer fails.
    pub async fn download_resource(
        self,
        path: &ResourcePath,
        destination: &crate::LocalAbsolutePath,
        range: Option<ResourceByteRange>,
        options: &ResourceTransferOptions,
    ) -> Result<ResourceDownload> {
        crate::error::at_entry!("FilesClient::download_resource", async move {
            let destination = destination.as_path();
            validate_destination(
                destination,
                crate::error::context!(
                    "FilesClient::download_resource",
                    Validate,
                    Some("destination")
                ),
            )?;
            let mut url = self
                .0
                .resource_url("rest/f/api/raw", path)
                .map_err(|error| {
                    crate::core::validation_at(
                        error,
                        crate::error::context!(
                            "FilesClient::download_resource",
                            Validate,
                            Some("path")
                        ),
                    )
                })?;
            if range.is_none() {
                // In v2.33.2 the directory branch validates the archive algorithm
                // before building an archive. The file branch streams the resolved
                // object without consulting it, including an empty regular file.
                url.query_pairs_mut().append_pair("algo", "none");
            }
            self.0
                .download_resource_url(url, destination, range, None, options)
                .await
        })
        .await
    }

    /// Ask the engine to archive an explicit directory, then stream the archive
    /// to a NEW absolute local file. No SDK extraction or filename choice occurs.
    /// Limits, deadlines and cleanup match download_resource.
    ///
    /// # Errors
    ///
    /// Returns `LocalIo` if the local file cannot be accessed, `LimitExceeded` above the transfer
    /// budget or a request error if the transfer fails.
    pub async fn download_resource_archive(
        self,
        path: &ResourcePath,
        format: ResourceArchiveFormat,
        destination: &crate::LocalAbsolutePath,
        options: &ResourceTransferOptions,
    ) -> Result<ResourceDownload> {
        crate::error::at_entry!("FilesClient::download_resource_archive", async move {
            let destination = destination.as_path();
            validate_destination(
                destination,
                crate::error::context!(
                    "FilesClient::download_resource_archive",
                    Validate,
                    Some("destination")
                ),
            )?;
            let mut url = self
                .0
                .resource_url("rest/f/api/raw", path)
                .map_err(|error| {
                    crate::core::validation_at(
                        error,
                        crate::error::context!(
                            "FilesClient::download_resource_archive",
                            Validate,
                            Some("path")
                        ),
                    )
                })?;
            url.query_pairs_mut().append_pair("algo", format.name());
            within(options.deadline, "download resource archive", async {
                if !self.resource_info(path).await?.is_dir {
                    return Err(rejected("archive input must be a directory"));
                }
                self.0
                    .download_resource_url(url, destination, None, Some(format), options)
                    .await
            })
            .await
        })
        .await
    }

    /// Archive 1..=1024 relative resources within one explicit base directory.
    /// Select logical slash-delimited paths. Each volume-relative resource URI is
    /// escaped before the comma-separated selection is encoded as a query value;
    /// literal comma, percent, Unicode and Unix control filenames stay data.
    /// No local path is constructed from returned archive entry names.
    ///
    /// # Errors
    ///
    /// Returns `LocalIo` if the local file cannot be accessed, `LimitExceeded` above the transfer
    /// budget or a request error if the transfer fails.
    pub async fn download_selected_resources(
        self,
        base: &ResourcePath,
        selected: &[RelativeSubpath],
        format: ResourceArchiveFormat,
        destination: &crate::LocalAbsolutePath,
        options: &ResourceTransferOptions,
    ) -> Result<ResourceDownload> {
        crate::error::at_entry!("FilesClient::download_selected_resources", async move {
            let destination = destination.as_path();
            validate_destination(
                destination,
                crate::error::context!(
                    "FilesClient::download_selected_resources",
                    Validate,
                    Some("destination")
                ),
            )?;
            let selection_context = || {
                crate::error::context!(
                    "FilesClient::download_selected_resources",
                    Validate,
                    Some("selected")
                )
            };
            if selected.is_empty() {
                return Err(Error::InvalidInput {
                    reason: "select at least one resource",
                    issue: crate::InputIssue::Missing,
                    context: selection_context(),
                });
            }
            if selected.len() > 1024 {
                return Err(Error::LimitExceeded {
                    resource: crate::LimitResource::InputItems,
                    limit: 1024,
                    context: selection_context(),
                });
            }
            let root = ResourcePath::root(base.volume.clone(), base.style);
            let mut url = self
                .0
                .resource_url("rest/f/api/raw", &root)
                .map_err(|error| {
                    crate::core::validation_at(
                        error,
                        crate::error::context!(
                            "FilesClient::download_selected_resources",
                            Validate,
                            Some("base")
                        ),
                    )
                })?;
            let root_prefix = url.path().to_owned();
            let mut names = Vec::with_capacity(selected.len());
            let mut selected_bytes = 0usize;
            for selected_path in selected {
                let relative = crate::selective::logical_target_path(selected_path, base.style)
                    .map_err(|error| crate::core::validation_at(error, selection_context()))?;
                let mut full = base.clone();
                for part in relative.split('/') {
                    full = full
                        .native_child(part)
                        .map_err(|error| crate::core::validation_at(error, selection_context()))?;
                }
                let encoded = self.0.resource_url("rest/f/api/raw", &full)?;
                let name = encoded
                    .path()
                    .strip_prefix(&root_prefix)
                    .ok_or_else(|| rejected("selected URI escaped its volume root"))?
                    .to_owned();
                selected_bytes = selected_bytes.saturating_add(name.len() + 1);
                if selected_bytes > 64 * 1024 {
                    return Err(Error::LimitExceeded {
                        resource: crate::LimitResource::UrlBytes,
                        limit: 64 * 1024,
                        context: selection_context(),
                    });
                }
                if names.contains(&name) {
                    return Err(Error::InvalidInput {
                        reason: "archive selection contains a duplicate",
                        issue: crate::InputIssue::Format,
                        context: selection_context(),
                    });
                }
                names.push(name);
            }
            // The fixed native endpoint resolves files from the VOLUME root. It
            // does not interpret the selection relative to the requested base URL.
            url.query_pairs_mut()
                .append_pair("files", &names.join(","))
                .append_pair("algo", format.name());
            within(options.deadline, "download selected resources", async {
                if !self.resource_info(base).await?.is_dir {
                    return Err(rejected("archive selection base must be a directory"));
                }
                self.0
                    .download_resource_url(url, destination, None, Some(format), options)
                    .await
            })
            .await
        })
        .await
    }

    /// Stream a regular, non-symlink local file once. Hash the complete input
    /// before POST, then verify the remote SHA-256 after the known acknowledgement.
    /// Keep the input immutable throughout. No automatic retry/cleanup occurs;
    /// cancellation or an error after POST can leave a partial/replaced target.
    /// RejectExisting delegates conflict refusal to the kernel, without claiming
    /// an atomic transaction against other writers. Local input is never changed.
    ///
    /// # Errors
    ///
    /// Input checks can return `LocalIo` or `LimitExceeded` before upload.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn upload_resource(
        self,
        path: &ResourcePath,
        source: &crate::LocalAbsolutePath,
        conflict: ResourceUploadConflict,
        options: &ResourceTransferOptions,
    ) -> Result<ResourceUpload> {
        crate::error::at_entry!("FilesClient::upload_resource", async move {
            let source = source.as_path();
            if path.components.is_empty() {
                return Err(rejected("an upload must name a file within its volume"));
            }
            let mut url = self
                .0
                .resource_url("rest/f/api/resources", path)
                .map_err(|error| {
                    crate::core::validation_at(
                        error,
                        crate::error::context!(
                            "FilesClient::upload_resource",
                            Validate,
                            Some("path")
                        ),
                    )
                })?;
            url.query_pairs_mut().append_pair(
                "override",
                match conflict {
                    ResourceUploadConflict::RejectExisting => "false",
                    ResourceUploadConflict::Replace => "true",
                },
            );
            let operation = "upload file resource";
            let mut attempted = false;
            // The outer deadline also covers input hashing and post-upload checksum.
            // It does not imply rollback or that the server stopped writing on cancel.
            within(options.deadline, operation, async {
                let _guard = self.0.connection.mutation_lock.lock().await;
                self.0.system_status().await?;
                let input = prepare_upload(source, options.max_bytes).await?;
                let total = input.bytes;
                let sha256 = input.sha256;
                let request = self
                    .0
                    .connection
                    .http
                    .post(url)
                    .header("X-API-Key", self.0.connection.key.header())
                    .header("Content-Type", "application/octet-stream")
                    .header("Content-Length", total)
                    .timeout(options.deadline)
                    .body(input.stream());
                attempted = true;
                let (status, body) = self
                    .0
                    .connection
                    .request_prepared(operation, request, true)
                    .await?;
                if body != b"200 OK\n" {
                    return Err(mutation_error(
                        operation,
                        true,
                        Error::InvalidResponse {
                            operation,
                            response: Some(ResponseDiagnostic::new(status, body)),
                            issue: crate::ResponseIssue::Decode,
                            source: None,
                            context: crate::error::context!(
                                "FilesClient::upload_resource",
                                Receive
                            ),
                        },
                    ));
                }
                let remote = self
                    .resource_checksum(path, ResourceChecksum::Sha256)
                    .await
                    .map_err(|e| mutation_error(operation, true, e))?;
                let expected = crate::internal::hex_digest::encode_lower(&sha256);
                if !remote.eq_ignore_ascii_case(&expected) {
                    return Err(mutation_error(
                        operation,
                        true,
                        rejected("uploaded remote digest differs from the complete local input"),
                    ));
                }
                Ok(ResourceUpload {
                    bytes: total,
                    sha256,
                })
            })
            .await
            .map_err(|e| match e {
                Error::Timeout { .. } if attempted => mutation_error(operation, true, e),
                other => other,
            })
        })
        .await
    }

    /// Upload one dedicated local file and verify the selected remote
    /// destination within a single operation deadline. With `Replace` an
    /// exact existing match needs no write. With `RejectExisting` a current
    /// destination is refused, and the native conflict check remains active
    /// during upload. The SDK never repeats a write after an uncertain reply.
    ///
    /// Keep the input immutable until the operation returns, and coordinate
    /// other writers to this destination. Readback proves the observed bytes,
    /// including when the original acknowledgement remains unknown.
    ///
    /// # Errors
    ///
    /// Invalid input or request setup can fail directly. In `Ok(report)`, inspect
    /// `original` for preflight or submission errors and `observation_error` for
    /// failed verification. Preserve `MutationOutcomeUnknown` after dispatch.
    /// With `RejectExisting`, an existing file fails preflight inside the report.
    /// With `Replace`, matching bytes can skip the upload. Check `outcome` and `write`.
    pub async fn upload_file_and_verify(
        self,
        path: &ResourcePath,
        source: &crate::LocalAbsolutePath,
        conflict: ResourceUploadConflict,
        max_bytes: crate::ByteLimit,
        options: OperationOptions,
    ) -> Result<VerifiedUploadReport> {
        crate::error::at_entry!("FilesClient::upload_file_and_verify", async move {
            const UPLOAD: &str = "upload the selected local file";
            const CHECK: &str = "check the uploaded destination";
            use VerifiedUploadOutcome as Outcome;
            let source = source.as_path();
            let max_bytes = max_bytes.get();
            if path.components.is_empty() {
                return Err(rejected("a verified upload requires an absolute local file, a destination filename and a positive byte bound"));
            }
            if self.0.instance().version.version != crate::BASELINE_ENGINE_VERSION {
                return Err(rejected(
                    "the selected engine version has no verified upload contract",
                ));
            }
            let mut url = self.0.resource_url("rest/f/api/resources", path).map_err(|error| crate::core::validation_at(error, crate::error::context!("FilesClient::upload_file_and_verify", Validate, Some("path"))))?;
            url.query_pairs_mut().append_pair(
                "override",
                if conflict == ResourceUploadConflict::Replace {
                    "true"
                } else {
                    "false"
                },
            );
            let context = options.start()?;
            let deadline = context.dispatch_deadline();
            let mut report = VerifiedUploadReport {
                outcome: Outcome::NotSubmitted,
                write: Default::default(),
                original: None,
                input: None,
                observed: None,
                observation_error: None,
            };
            let mut guard = None;
            let attempt = context
                .wait(deadline, UPLOAD, async {
                    context.phase(OperationPhase::Checking);
                    guard = Some(self.0.connection.mutation_lock.lock().await);
                    let input = prepare_upload(source, max_bytes).await?;
                    let expected = ResourceUpload {
                        bytes: input.bytes,
                        sha256: input.sha256,
                    };
                    report.input = Some(expected.clone());
                    match self.0.read_upload_target(path).await? {
                        ObservedUploadTarget::Absent => {}
                        _ if conflict == ResourceUploadConflict::RejectExisting => {
                            return Err(Error::ResourceAlreadyExists {
                                context: crate::error::context!(
                                    "FilesClient::upload_file_and_verify",
                                    Preflight
                                ),
                            })
                        }
                        ObservedUploadTarget::Directory => {
                            return Err(rejected("the selected upload destination is a directory"))
                        }
                        ObservedUploadTarget::File(current) if same_upload(&current, &expected) => {
                            report.observed = Some(current);
                            return Ok(false);
                        }
                        ObservedUploadTarget::File(_) => {}
                    }
                    self.0.system_status().await?;
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining < Duration::from_millis(1) {
                        return Err(Error::Timeout {
                            operation: UPLOAD,
                            source: None,
                            context: crate::error::context!(
                                "FilesClient::upload_file_and_verify",
                                Receive
                            ),
                        });
                    }
                    let request = self
                        .0
                        .connection
                        .authorized_request(reqwest::Method::POST, url, None)
                        .header("Content-Type", "application/octet-stream")
                        .header("Content-Length", expected.bytes)
                        .timeout(remaining)
                        .body(input.stream());
                    let response = self
                        .0
                        .connection
                        .send_workflow_write(UPLOAD, request, &context, &mut report.write, None)
                        .await?;
                    if response.body != b"200 OK\n" {
                        return Err(mutation_error(
                            UPLOAD,
                            true,
                            Error::InvalidResponse {
                                operation: UPLOAD,
                                response: Some(ResponseDiagnostic::new(response.status, response.body)),
                                issue: crate::ResponseIssue::Decode,
                                source: None,
                                context: crate::error::context!(
                                    "FilesClient::upload_file_and_verify",
                                    Receive
                                ),
                            },
                        ));
                    }
                    Ok(true)
                })
                .await;
            if matches!(attempt, Ok(false)) {
                report.outcome = Outcome::AlreadyMatches;
            } else {
                report.original = Some(workflow_write_result(
                    UPLOAD,
                    report.write,
                    attempt.map(|_| ()),
                ));
                if report.write.response_complete
                    && matches!(
                        report.original,
                        Some(Err(
                            Error::Authentication { .. } | Error::AccessDenied { .. }
                        ))
                    )
                {
                    report.outcome = Outcome::Rejected;
                } else if report.write.dispatched {
                    context.phase(OperationPhase::Verifying);
                    match context
                        .wait(context.deadline, CHECK, self.0.read_upload_target(path))
                        .await
                    {
                        Ok(ObservedUploadTarget::Absent) => report.outcome = Outcome::CurrentAbsent,
                        Ok(ObservedUploadTarget::Directory) => report.outcome = Outcome::CurrentDiffers,
                        Ok(ObservedUploadTarget::File(current)) => {
                            report.outcome = if report
                                .input
                                .as_ref()
                                .is_some_and(|expected| same_upload(&current, expected))
                            {
                                Outcome::CurrentMatches
                            } else {
                                Outcome::CurrentDiffers
                            };
                            report.observed = Some(current);
                        }
                        Err(source) => {
                            report.outcome = Outcome::Unconfirmed;
                            report.observation_error = Some(source);
                        }
                    }
                }
            }
            drop(guard);
            context.phase(OperationPhase::Finished);
            Ok(report)
        }).await
    }
}

enum ObservedUploadTarget {
    Absent,
    Directory,
    File(ResourceUpload),
}

fn same_upload(a: &ResourceUpload, b: &ResourceUpload) -> bool {
    a.bytes == b.bytes && a.sha256 == b.sha256
}
struct PreparedUpload {
    input: tokio::fs::File,
    bytes: u64,
    sha256: [u8; 32],
}

impl PreparedUpload {
    fn stream(self) -> reqwest::Body {
        reqwest::Body::wrap_stream(tokio_util::io::ReaderStream::with_capacity(
            self.input.take(self.bytes),
            65536,
        ))
    }
}

async fn prepare_upload(source: &Path, max_bytes: u64) -> Result<PreparedUpload> {
    let mut open = tokio::fs::OpenOptions::new();
    open.read(true);
    #[cfg(unix)]
    {
        open.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        open.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut input = open
        .open(source)
        .await
        .map_err(|e| local("open upload input", e))?;
    let metadata = input
        .metadata()
        .await
        .map_err(|e| local("inspect upload input", e))?;
    if !metadata.is_file() {
        return Err(rejected("upload input is not a regular file"));
    }
    if metadata.len() > max_bytes {
        return Err(transfer_limit(
            max_bytes,
            crate::error::context!("FilesClient::upload_resource", Preflight),
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
        {
            return Err(rejected("upload input is a reparse point"));
        }
    }
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut buffer = vec![0; 65536];
    loop {
        let count = input
            .read(&mut buffer)
            .await
            .map_err(|e| local("hash upload input", e))?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| rejected("upload size overflow"))?;
        if total > max_bytes {
            return Err(transfer_limit(
                max_bytes,
                crate::error::context!("FilesClient::upload_resource", Preflight),
            ));
        }
        hash.update(&buffer[..count]);
    }
    if total != metadata.len() {
        return Err(rejected("upload input changed length during preparation"));
    }
    let sha256: [u8; 32] = hash.finalize().into();
    input
        .rewind()
        .await
        .map_err(|e| local("rewind upload input", e))?;
    Ok(PreparedUpload {
        input,
        bytes: total,
        sha256,
    })
}

pub(super) fn validate_destination(path: &Path, context: crate::ErrorContext) -> Result<()> {
    crate::internal::validate::download_leaf(path).map_err(|failure| {
        crate::core::bounded_input(
            failure,
            crate::LimitResource::PathBytes,
            crate::InputIssue::Format,
            context,
        )
    })
}
fn rejected(reason: &'static str) -> Error {
    Error::PreconditionFailed {
        reason,
        condition: crate::Precondition::TransferContract,
        context: crate::ErrorContext::request("transfer resource", crate::ErrorStage::Preflight),
    }
}
fn local(operation: &'static str, source: std::io::Error) -> Error {
    Error::local_io(
        operation,
        source,
        crate::ErrorContext::request("transfer resource", crate::ErrorStage::Persist),
    )
}
async fn within<T>(
    deadline: Duration,
    operation: &'static str,
    future: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    crate::internal::http::observed_wait(async {
        tokio::time::timeout(deadline, future)
            .await
            .map_err(|_| Error::Timeout {
                operation,
                source: None,
                context: crate::ErrorContext::request(operation, crate::ErrorStage::Receive),
            })?
    })
    .await
}

#[test]
fn download_output_must_end_at_the_exact_leaf() -> Result<()> {
    let output = std::env::temp_dir().join("synthetic-output");
    let exact = crate::LocalAbsolutePath::parse(&output)?;
    let check = |path: &Path| {
        validate_destination(
            path,
            crate::error::context!(
                "FilesClient::download_resource",
                Validate,
                Some("destination")
            ),
        )
    };
    check(exact.as_path())?;
    let trailing = crate::LocalAbsolutePath::new(output.join(""))?;
    assert!(check(trailing.as_path()).is_err());
    #[cfg(windows)]
    for name in ["leaf.", "leaf ", "leaf:stream"] {
        assert!(check(&std::env::temp_dir().join(name)).is_err());
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn transfer_failure_preserves_cleanup_refusal_in_shared_parent() -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir()?;
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))?;
    for mode in [0o700, 0o755] {
        let parent = root.path().canonicalize()?.join(format!("parent-{mode:o}"));
        std::fs::create_dir(&parent)?;
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode))?;
        let path = parent.join("partial");
        let mut owner = DirectOutput::create(path.clone())?;
        owner.write(b"a")?;
        let primary = transfer_limit(
            1,
            crate::error::context!("FilesClient::download_resource", Receive),
        );
        let error = finish_output(Some(owner), Err(primary)).await.unwrap_err();
        assert!(matches!(
            error,
            Error::LimitExceeded {
                resource: crate::LimitResource::TransferBytes,
                limit: 1,
                ..
            }
        ));
        assert_eq!(error.location().entry(), "FilesClient::download_resource");
        assert_eq!(error.location().parameter(), None);
        if mode == 0o755 {
            assert!(matches!(
                error.secondary_error(),
                Some(Error::LocalIo { .. })
            ));
            assert_eq!(std::fs::read(path)?, b"a");
        } else {
            assert!(error.secondary_error().is_none());
            assert!(!path.try_exists()?);
        }
    }
    Ok(())
}
