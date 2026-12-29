//! Explicit bounded transfers; a short-lived native owner survives future/runtime cancellation.

use super::{archive, native};
use crate::internal::{
    fs_safe::{self, DownloadStage},
    http::validate_source,
    limits::MAX_FALLBACK_SOURCES,
    retry::retryable_download,
    worker_pool,
};
use crate::{Error, LocalProgram, OfficialProgram, Result};
use sha2::{Digest, Sha256};
#[cfg(any(unix, test))]
use std::fs;
use std::{
    fs::File,
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::oneshot;
use url::Url;

/// An explicit transfer request. Construction never creates files or contacts a server.
/// Enable the optional `download` feature to use this API.
#[derive(Clone)]
pub struct DownloadOptions {
    asset: OfficialProgram,
    destination: PathBuf,
    source: Url,
    local: Option<PathBuf>,
    fallbacks: Vec<Url>,
    retention: Option<PathBuf>,
    #[cfg(test)]
    after_verify: Option<fn(&Path)>,
    #[cfg(test)]
    fail_after_ready: Option<bool>,
    timeout: Duration,
    cache_lease: Option<Arc<dyn Send + Sync>>,
}
impl std::fmt::Debug for DownloadOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DownloadOptions")
            .field("target", &self.asset.target())
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}
fn validate_path(path: &Path, context: crate::ErrorContext) -> Result<()> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if !path.is_absolute()
        || path.file_name().is_none()
        || bytes.contains(&0)
        || bytes
            .split(|&b| b == b'/' || cfg!(windows) && b == b'\\')
            .any(|part| matches!(part, b"." | b".."))
    {
        return Err(Error::InvalidInput {
            reason: "expected an absolute path without dot components or NUL",
            issue: crate::InputIssue::Format,
            context,
        });
    }
    Ok(())
}
pub(super) fn fallback_sources(
    sources: impl IntoIterator<Item = crate::releases::DownloadSourceUrl>,
    context: crate::ErrorContext,
) -> Result<Vec<crate::releases::DownloadSourceUrl>> {
    let mut urls = Vec::new();
    for source in sources {
        if urls.len() == MAX_FALLBACK_SOURCES {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::InputItems,
                limit: MAX_FALLBACK_SOURCES,
                context,
            });
        }
        urls.push(source);
    }
    Ok(urls)
}

/// Prepare a verified local archive without selecting any network source.
#[derive(Clone)]
#[non_exhaustive]
pub struct LocalArchiveOptions(DownloadOptions);
crate::internal::redact::private_debug!(LocalArchiveOptions);
impl LocalArchiveOptions {
    /// Select a local archive and a new destination without opening either path.
    /// [`Self::prepare`] copies the archive into private staging and verifies it
    /// against the selected asset before extraction.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if either path lacks a final file or directory name.
    pub fn new(
        asset: OfficialProgram,
        archive_path: crate::LocalAbsolutePath,
        destination: crate::LocalAbsolutePath,
    ) -> Result<Self> {
        let path = archive_path.into_path_buf();
        validate_path(
            &path,
            crate::error::context!("LocalArchiveOptions::new", Validate, Some("archive_path")),
        )?;
        let mut options = DownloadOptions::new(asset, destination).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("LocalArchiveOptions::new", Validate, Some("destination")),
            )
        })?;
        options.local = Some(path);
        Ok(Self(options))
    }
    /// Bound checksum verification and extraction.
    pub fn timeout(mut self, timeout: crate::NonZeroTimeout) -> Self {
        self.0 = self.0.timeout(timeout);
        self
    }
    /// Retain the verified archive in an existing directory.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the retention directory lacks a final name.
    pub fn retain_archive_in(mut self, directory: crate::LocalAbsolutePath) -> Result<Self> {
        self.0 = self.0.retain_archive_in(directory).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!(
                    "LocalArchiveOptions::retain_archive_in",
                    Validate,
                    Some("directory")
                ),
            )
        })?;
        Ok(self)
    }
    /// Verify and extract the selected local archive.
    ///
    /// # Errors
    ///
    /// Returns `InvalidArtifact` if verification fails or `LocalIo` if the archive or destination
    /// cannot be accessed.
    pub async fn prepare(self) -> Result<PreparedProgram> {
        self.0
            .prepare_at(&const { crate::ErrorLocation::new("LocalArchiveOptions::prepare", None) })
            .await
    }
}
impl DownloadOptions {
    /// Select ordered mirrors for transient transfer failures only. All pins remain mandatory.
    ///
    /// # Errors
    ///
    /// Returns `LimitExceeded` for more than 16 fallback sources.
    pub fn fallback_sources(
        mut self,
        sources: impl IntoIterator<Item = crate::releases::DownloadSourceUrl>,
    ) -> Result<Self> {
        self.fallbacks = fallback_sources(
            sources,
            crate::error::context!(
                "DownloadOptions::fallback_sources",
                Validate,
                Some("sources")
            ),
        )?
        .into_iter()
        .map(crate::releases::DownloadSourceUrl::into_url)
        .collect();
        Ok(self)
    }
    /// Preserve verified bytes in an existing directory. Any filename collision fails closed.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the retention directory lacks a final name.
    pub fn retain_archive_in(mut self, directory: crate::LocalAbsolutePath) -> Result<Self> {
        let path = directory.into_path_buf();
        validate_path(
            &path,
            crate::error::context!(
                "DownloadOptions::retain_archive_in",
                Validate,
                Some("directory")
            ),
        )?;
        self.retention = Some(path);
        Ok(self)
    }
    async fn transfer(&self, sender: &mpsc::SyncSender<Message>) -> Result<()> {
        let client = crate::internal::http::download_client()?;
        let mut first = None;
        for source in std::iter::once(&self.source).chain(&self.fallbacks) {
            for attempt in 0..=3 {
                if first.is_some() {
                    send(sender, Message::Reset).await?;
                }
                match self.get(&client, source.clone(), sender).await {
                    Ok(()) => return Ok(()),
                    Err(error) if retryable_download(&error) => {
                        first.get_or_insert(error);
                        if attempt < 3 {
                            tokio::time::sleep(Duration::from_millis(25 << attempt)).await;
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Err(first.expect("the primary source was attempted"))
    }
    async fn get(
        &self,
        client: &reqwest::Client,
        source: Url,
        sender: &mpsc::SyncSender<Message>,
    ) -> Result<()> {
        let mut url = source.clone();
        let mut redirects = 0;
        let mut response = loop {
            crate::internal::http::begin_request();
            let response = client.get(url.clone()).send().await.map_err(transport)?;
            crate::internal::http::note_headers(response.status().as_u16());
            crate::internal::http::validate_headers(response.headers()).map_err(|failure| {
                failure.error("download fixed program", response.status().as_u16())
            })?;
            if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) || redirects == 3
            {
                break response;
            }
            let next = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .filter(|raw| !raw.contains('#'))
                .and_then(|raw| url.join(raw).ok())
                .filter(|next| next.origin() == source.origin() && validate_source(next).is_ok());
            let Some(next) = next else {
                break response;
            };
            redirects += 1;
            url = next;
        };
        if response.status() != reqwest::StatusCode::OK {
            return Err(Error::Http {
                response: crate::ResponseDiagnostic::partial(
                    response.status().as_u16(),
                    crate::internal::redact::Payload::partial(
                        crate::internal::redact::DiagnosticKind::Response,
                        &[],
                        0,
                        response.content_length(),
                        crate::PayloadState::Unavailable,
                    ),
                ),
                context: crate::error::context!("DownloadOptions::prepare", Receive),
            }
            .observed(Some(response.status().as_u16()), false));
        }
        if response
            .content_length()
            .is_some_and(|n| n != self.asset.archive_bytes())
        {
            return Err(rejected(
                "source content length does not match the fixed archive",
            ));
        }
        let mut received = 0_u64;
        let status = response.status().as_u16();
        while let Some(chunk) = response.chunk().await.map_err(|error| {
            crate::internal::http::body_error("download fixed program", error, status)
        })? {
            received = received
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| rejected("archive length overflow"))?;
            if received > self.asset.archive_bytes() {
                return Err(rejected("source exceeded the fixed archive size"));
            }
            for part in chunk.chunks(64 * 1024) {
                send(sender, Message::Chunk(part.to_vec())).await?;
            }
        }
        crate::internal::http::note_complete();
        if received != self.asset.archive_bytes() {
            return Err(rejected("source ended before the fixed archive size"));
        }
        Ok(())
    }

    /// Choose a fixed asset and destination without making a request or creating files.
    /// [`Self::prepare`] requires an existing parent and refuses an existing destination.
    /// Its default five-minute timeout covers transfer, verification and extraction.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the destination lacks a final directory name.
    pub fn new(asset: OfficialProgram, destination: crate::LocalAbsolutePath) -> Result<Self> {
        let destination = destination.into_path_buf();
        validate_path(
            &destination,
            crate::error::context!("DownloadOptions::new", Validate, Some("destination")),
        )?;
        Ok(Self {
            source: asset.download_url().clone(),
            local: None,
            fallbacks: Vec::new(),
            retention: None,
            #[cfg(test)]
            after_verify: None,
            #[cfg(test)]
            fail_after_ready: None,
            asset,
            destination,
            timeout: Duration::from_secs(300),
            cache_lease: None,
        })
    }
    /// Bound the complete transfer, checksum and extraction operation.
    pub fn timeout(mut self, timeout: crate::NonZeroTimeout) -> Self {
        self.timeout = timeout.as_duration();
        self
    }
    /// Explicit mirror override, retaining the immutable official hash and size.
    /// HTTPS or literal loopback HTTP only; no userinfo, query or fragment.
    /// Ambient proxies are ignored, and redirects cannot change the source host.
    pub fn source_url(mut self, source: crate::releases::DownloadSourceUrl) -> Self {
        self.source = source.into_url();
        self
    }
    pub(super) fn cache_lease(mut self, lease: Arc<dyn Send + Sync>) -> Self {
        self.cache_lease = Some(lease);
        self
    }
    /// Download, verify the complete archive and extract only its exact regular executable.
    /// Dropping this future cancels its native file owner without depending on Tokio shutdown.
    /// Cancellation racing the final commit can leave a complete verified destination;
    /// an existing destination is always refused on a subsequent call.
    ///
    /// # Errors
    ///
    /// Returns `InvalidArtifact` if verification fails or `LocalIo` if the archive or destination
    /// cannot be accessed.
    pub async fn prepare(self) -> Result<PreparedProgram> {
        self.prepare_at(&const { crate::ErrorLocation::new("DownloadOptions::prepare", None) })
            .await
    }

    pub(super) async fn prepare_at(
        self,
        entry: &'static crate::ErrorLocation,
    ) -> Result<PreparedProgram> {
        crate::error::request_scope(
            entry,
            crate::internal::http::observed_wait(async move {
                crate::error::require_runtime(crate::error::context!(
                    "DownloadOptions::prepare",
                    Preflight
                ))?;
                let timeout = self.timeout;
                let cancelled = Arc::new(AtomicBool::new(false));
                let _cancel = Cancel(cancelled.clone());
                let (sender, receiver) = mpsc::sync_channel(2);
                let (ready_tx, ready_rx) = oneshot::channel();
                let deadline = Instant::now()
                    .checked_add(timeout)
                    .ok_or_else(|| rejected("invalid preparation deadline"))?;
                let options = self.clone();
                let result_rx = worker_pool::run(
                    deadline.into(),
                    super::blocking_work(entry, move || {
                        worker(options, receiver, cancelled, ready_tx, deadline)
                    }),
                );
                tokio::pin!(result_rx);
                let transfer = async {
                    if ready_rx.await.is_ok() && self.local.is_none() {
                        self.transfer(&sender).await?;
                        send(&sender, Message::Finish).await?;
                    }
                    Ok::<_, Error>(())
                };
                // Keep polling the owner during network waits and retry backoff.
                let (sent, completed) = tokio::select! {
                    biased;
                    result = &mut result_rx => (Ok(()), Some(result)),
                    sent = transfer => (sent, None),
                };
                drop(sender);
                let result = match completed {
                    Some(result) => result,
                    None => result_rx.await,
                };
                match result.map_err(owner_error)?? {
                    Some(program) => Ok(program),
                    None => {
                        sent?;
                        Err(owner_lost())
                    }
                }
            }),
        )
        .await
    }
}

/// A program extracted from a complete, matching fixed official archive.
/// This is static artifact evidence; managed startup separately checks its actual version.
pub struct PreparedProgram {
    program: LocalProgram,
    asset: OfficialProgram,
    executable_sha256: [u8; 32],
    cache_owner: Option<Staging>,
}
impl std::fmt::Debug for PreparedProgram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedProgram")
            .field("program", &self.program)
            .field("target", &self.asset.target())
            .finish_non_exhaustive()
    }
}
impl PreparedProgram {
    /// Native program path with its actual extracted executable digest pinned.
    pub fn program(&self) -> &LocalProgram {
        &self.program
    }
    /// Fixed archive identity used for this preparation.
    pub fn asset(&self) -> &OfficialProgram {
        &self.asset
    }
    /// Actual extracted executable SHA-256, distinct from the archive digest.
    pub fn executable_sha256(&self) -> [u8; 32] {
        self.executable_sha256
    }
    pub(super) fn bind_generation(&mut self, destination: &Path) -> io::Result<()> {
        let owner = self
            .cache_owner
            .as_mut()
            .ok_or_else(|| io::Error::other("missing cache owner"))?;
        let source = owner
            .handle
            .as_ref()
            .ok_or_else(|| io::Error::other("missing preparation handle"))?;
        source.verify()?;
        let identity = source.identity()?;
        owner.parent.verify()?;
        if destination.try_exists()? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        // Windows strict pins deny deletion. Release the source before rename,
        // then rebind only to the original private directory identity.
        let source = owner.handle.take().expect("verified preparation handle");
        #[cfg(windows)]
        let mut moved = false;
        #[cfg(windows)]
        let publication = owner
            .parent
            .publish_generation(source, destination, &mut moved);
        #[cfg(unix)]
        let publication = {
            drop(source);
            std::fs::rename(&owner.directory, destination)
        };
        if let Err(error) = publication {
            #[cfg(windows)]
            if moved {
                // A failed pin restoration leaves neither path safe for rollback.
                return Err(error);
            }
            if let Ok(original) = native::Directory::walk(&owner.directory) {
                if original.identity().is_ok_and(|current| current == identity) {
                    owner.handle = Some(original);
                }
            }
            return Err(error);
        }
        let rebound = native::Directory::walk(destination)?;
        rebound.verify()?;
        if rebound.identity()? != identity {
            return Err(io::Error::other("cache generation changed"));
        }
        owner.directory = destination.to_owned();
        owner.handle = Some(rebound);
        self.program = LocalProgram::new(
            crate::LocalAbsolutePath::parse(destination.join(&owner.executable_name))
                .map_err(io::Error::other)?,
        )
        .expected_sha256(self.executable_sha256);
        Ok(())
    }

    pub(super) fn persist_cache_provenance(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        let owner = self
            .cache_owner
            .as_mut()
            .ok_or_else(|| io::Error::other("missing cache owner"))?;
        let handle = owner.handle.as_ref().expect("live preparation directory");
        let (stage, mut file) = DownloadStage::temporary(handle)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        let identity = stage.publish_new_with_peers(Path::new(name), &[&owner.parent])?;
        owner.provenance = Some((name.to_owned(), identity));
        Ok(())
    }

    pub(super) fn replace_in_cache_parent(
        &self,
        stage: fs_safe::PrivateStage,
        destination: &Path,
    ) -> io::Result<()> {
        #[cfg(unix)]
        return stage.replace(destination);
        #[cfg(windows)]
        {
            let owner = self
                .cache_owner
                .as_ref()
                .ok_or_else(|| io::Error::other("missing cache owner"))?;
            let handle = owner.handle.as_ref().expect("live preparation directory");
            owner.parent.replace_cache_index(handle, stage, destination)
        }
    }

    pub(super) fn retain_in_cache(&mut self) {
        if let Some(owner) = &mut self.cache_owner {
            owner.retain_committed = true;
        }
    }
}

fn owner_lost() -> Error {
    Error::TaskFailed {
        source: None,
        context: crate::error::context!("DownloadOptions::prepare", Persist),
    }
}
fn owner_error(error: worker_pool::WorkerError) -> Error {
    match error {
        worker_pool::WorkerError::Timeout => Error::Timeout {
            operation: "prepare fixed program",
            source: None,
            context: crate::error::context!("DownloadOptions::prepare", Receive),
        },
        worker_pool::WorkerError::Spawn(source) => io("start program preparation owner", source),
        worker_pool::WorkerError::Closed | worker_pool::WorkerError::WorkerLost => owner_lost(),
    }
}

enum Message {
    Reset,
    Chunk(Vec<u8>),
    Finish,
}
struct Cancel(Arc<AtomicBool>);
impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
async fn send(sender: &mpsc::SyncSender<Message>, mut message: Message) -> Result<()> {
    loop {
        match sender.try_send(message) {
            Ok(()) => return Ok(()),
            Err(mpsc::TrySendError::Full(value)) => {
                message = value;
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            Err(mpsc::TrySendError::Disconnected(_)) => return Err(owner_lost()),
        }
    }
}
pub(super) fn rejected(reason: &'static str) -> Error {
    Error::InvalidArtifact {
        reason,
        source: None,
        kind: crate::ArtifactKind::Archive,
        context: crate::error::context!("DownloadOptions::prepare", Verify),
    }
}
pub(super) fn io(operation: &'static str, source: std::io::Error) -> Error {
    Error::local_io(
        operation,
        source,
        crate::error::context!("DownloadOptions::prepare", Persist),
    )
}
fn transport(source: reqwest::Error) -> Error {
    crate::internal::http::transport_error("download fixed program", source)
}
struct Staging {
    directory: PathBuf,
    parent: native::Directory,
    handle: Option<native::Directory>,
    committed: Option<native::FileIdentity>,
    provenance: Option<(String, native::FileIdentity)>,
    retain_committed: bool,
    executable_name: String,
    _cache_lease: Option<Arc<dyn Send + Sync>>,
}
impl Drop for Staging {
    fn drop(&mut self) {
        let Some(handle) = self.handle.take() else {
            return;
        };
        if let Some(identity) = self.committed {
            if self.retain_committed {
                return;
            }
            let _ = handle.unlink_checked_in(Path::new(&self.executable_name), identity);
        }
        if let Some((name, identity)) = &self.provenance {
            let _ = handle.unlink_checked_in(Path::new(name), *identity);
        }
        if let Some(name) = self.directory.file_name() {
            let _ = self.parent.remove_child(Path::new(name), handle);
        }
    }
}

fn open_archive(path: &Path) -> std::io::Result<File> {
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("missing archive parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("missing archive name"))?;
    native::Directory::walk(parent)?.open_regular_in(Path::new(name))
}
fn open_input(path: &Path, cancelled: &AtomicBool, deadline: Instant) -> Result<File> {
    let mut retries = 0;
    loop {
        check(cancelled, deadline)?;
        let error = match open_archive(path) {
            Ok(file) => return Ok(file),
            Err(e) => io("open regular archive input", e),
        };
        let Some(delay) = crate::internal::fs_safe::windows_sharing_retry_delay(&error, retries)
        else {
            return Err(error);
        };
        std::thread::sleep(delay.min(deadline.saturating_duration_since(Instant::now())));
        retries += 1;
    }
}

fn copy_bounded(
    input: File,
    output: &mut File,
    limit: u64,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<(u64, Sha256)> {
    let mut input = input.take(limit + 1);
    let mut buffer = [0; 65536];
    let mut size = 0;
    let mut hash = Sha256::new();
    loop {
        check(cancelled, deadline)?;
        let n = input
            .read(&mut buffer)
            .map_err(|e| io("read archive input", e))?;
        if n == 0 {
            return Ok((size, hash));
        }
        size += n as u64;
        if size > limit {
            return Err(rejected("archive exceeds fixed size"));
        }
        output
            .write_all(&buffer[..n])
            .map_err(|e| io("stage archive bytes", e))?;
        hash.update(&buffer[..n]);
    }
}
fn worker(
    options: DownloadOptions,
    receiver: mpsc::Receiver<Message>,
    cancelled: Arc<AtomicBool>,
    ready: oneshot::Sender<()>,
    deadline: Instant,
) -> Result<Option<PreparedProgram>> {
    let parent = options
        .destination
        .parent()
        .ok_or_else(|| rejected("missing destination parent"))?;
    let parent = native::Directory::walk(parent).map_err(|e| io("open preparation parent", e))?;
    let leaf = options
        .destination
        .file_name()
        .ok_or_else(|| rejected("missing destination name"))?;
    let handle = match parent.create_private_directory_in(Path::new(leaf)) {
        Ok(handle) => handle,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(rejected("destination already exists"));
        }
        Err(e) => return Err(io("create private preparation directory", e)),
    };
    let mut staging = Staging {
        directory: options.destination.clone(),
        parent,
        handle: Some(handle),
        committed: None,
        provenance: None,
        retain_committed: options.cache_lease.is_none(),
        executable_name: options.asset.executable_name().to_owned(),
        _cache_lease: options.cache_lease.clone(),
    };
    let directory = staging.handle.as_ref().expect("live preparation directory");
    let (archive_stage, mut archive) = DownloadStage::create(directory, "archive.part".into())
        .map_err(|e| io("create partial archive", e))?;
    #[cfg(test)]
    if options.fail_after_ready == Some(false) {
        return Err(io(
            "create partial archive",
            io::Error::from_raw_os_error(28),
        ));
    }
    ready
        .send(())
        .map_err(|_| rejected("preparation was cancelled before transfer"))?;
    let mut hash = Sha256::new();
    let mut size = 0_u64;
    if let Some(path) = &options.local {
        let input = open_input(path, &cancelled, deadline)?;
        (size, hash) = copy_bounded(
            input,
            &mut archive,
            options.asset.archive_bytes(),
            &cancelled,
            deadline,
        )?;
    } else {
        loop {
            check(&cancelled, deadline)?;
            match receiver.recv_timeout(Duration::from_millis(50)) {
                Ok(Message::Reset) => {
                    archive
                        .set_len(0)
                        .and_then(|()| archive.rewind())
                        .map_err(|e| io("reset partial archive", e))?;
                    size = 0;
                    hash = Sha256::new();
                }
                Ok(Message::Chunk(bytes)) => {
                    #[cfg(test)]
                    if options.fail_after_ready == Some(true) {
                        return Err(io(
                            "write partial archive",
                            io::Error::from_raw_os_error(28),
                        ));
                    }
                    size = size
                        .checked_add(bytes.len() as u64)
                        .ok_or_else(|| rejected("archive length overflow"))?;
                    if size > options.asset.archive_bytes() {
                        return Err(rejected("archive exceeds fixed size"));
                    }
                    archive
                        .write_all(&bytes)
                        .map_err(|e| io("write partial archive", e))?;
                    hash.update(bytes);
                }
                Ok(Message::Finish) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(None),
            }
        }
    }
    if size != options.asset.archive_bytes()
        || <[u8; 32]>::from(hash.finalize()) != options.asset.archive_sha256()
    {
        return Err(rejected(
            "archive size or SHA-256 does not match the fixed catalog",
        ));
    }
    archive
        .sync_all()
        .map_err(|e| io("sync verified archive", e))?;
    #[cfg(test)]
    if let (Some(hook), Some(path)) = (options.after_verify, &options.local) {
        hook(path);
    }
    archive
        .rewind()
        .map_err(|e| io("rewind verified archive", e))?;
    let (program_stage, mut program) =
        DownloadStage::temporary(directory).map_err(|e| io("create partial executable", e))?;
    let executable_sha256 = archive::extract(
        archive
            .try_clone()
            .map_err(|e| io("duplicate verified handle", e))?,
        &options.asset,
        &mut program,
        || check(&cancelled, deadline),
    )?;
    if options
        .asset
        .binary_sha256()
        .is_some_and(|pin| pin != executable_sha256)
    {
        return Err(rejected("executable SHA-256 mismatch"));
    }
    program
        .sync_all()
        .map_err(|e| io("sync verified executable", e))?;
    make_executable(&program)?;
    drop(program);
    if let Some(retention_path) = &options.retention {
        let retention = native::Directory::walk(retention_path)
            .map_err(|e| io("open retention directory", e))?;
        retention
            .check_private()
            .map_err(|e| io("validate private retention directory", e))?;
        let peers = [&staging.parent, directory];
        let (target, peers) = if retention
            .identity()
            .map_err(|e| io("identify retention directory", e))?
            == directory
                .identity()
                .map_err(|e| io("identify preparation directory", e))?
        {
            drop(retention);
            (directory, &peers[..1])
        } else {
            (&retention, &peers[..])
        };
        archive
            .rewind()
            .map_err(|e| io("rewind archive for retention", e))?;
        let (stage, mut retained) =
            DownloadStage::temporary(target).map_err(|e| io("stage retained archive", e))?;
        let (bytes, digest) = copy_bounded(archive, &mut retained, size, &cancelled, deadline)?;
        if bytes != size || <[u8; 32]>::from(digest.finalize()) != options.asset.archive_sha256() {
            return Err(rejected("verified archive changed before retention"));
        }
        retained
            .sync_all()
            .map_err(|e| io("sync retained archive", e))?;
        drop(retained);
        check(&cancelled, deadline)?;
        stage
            .publish_new_with_peers(Path::new(options.asset.archive_filename()), peers)
            .map_err(|e| io("publish retained archive without replacement", e))?;
    } else {
        drop(archive);
    }
    check(&cancelled, deadline)?;
    let final_path = staging.directory.join(options.asset.executable_name());
    archive_stage
        .remove()
        .map_err(|e| io("remove verified archive staging file", e))?;
    staging.committed = Some(
        program_stage
            .publish_new(Path::new(options.asset.executable_name()))
            .map_err(|e| io("commit verified executable without replacement", e))?,
    );
    let cache_owner = if options.cache_lease.is_some() {
        Some(staging)
    } else {
        None
    };
    Ok(Some(PreparedProgram {
        program: LocalProgram::new(crate::LocalAbsolutePath::parse(final_path)?)
            .expected_sha256(executable_sha256),
        asset: options.asset,
        executable_sha256,
        cache_owner,
    }))
}
pub(super) fn check(cancelled: &AtomicBool, deadline: Instant) -> Result<()> {
    if cancelled.load(Ordering::Acquire) {
        return Err(rejected("preparation was cancelled"));
    }
    if Instant::now() >= deadline {
        return Err(Error::Timeout {
            operation: "prepare fixed program",
            source: None,
            context: crate::error::context!("DownloadOptions::prepare", Receive),
        });
    }
    Ok(())
}
fn make_executable(file: &File) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|e| io("set executable permissions", e))?;
    }
    #[cfg(windows)]
    {
        let _ = file;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn cleanup_refuses_a_substituted_directory_even_with_matching_partial_filenames() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("owned");
        let moved = root.path().join("moved");
        let unrelated = root.path().join("unrelated");
        native::create_directory(&directory).unwrap();
        let handle = native::Directory::walk(&directory).unwrap();
        let guard = Staging {
            directory: directory.clone(),
            parent: native::Directory::walk(root.path()).unwrap(),
            handle: Some(handle),
            committed: None,
            provenance: None,
            retain_committed: true,
            executable_name: "verysync".into(),
            _cache_lease: None,
        };
        std::fs::write(directory.join("archive.part"), b"owned partial bytes").unwrap();
        std::fs::create_dir(&unrelated).unwrap();
        std::fs::write(unrelated.join("archive.part"), b"retain unrelated bytes").unwrap();
        std::fs::rename(&directory, &moved).unwrap();
        symlink(&unrelated, &directory).unwrap();
        drop(guard);
        assert_eq!(
            std::fs::read(unrelated.join("archive.part")).unwrap(),
            b"retain unrelated bytes"
        );
        assert_eq!(
            std::fs::read(moved.join("archive.part")).unwrap(),
            b"owned partial bytes"
        );
        assert!(std::fs::symlink_metadata(directory)
            .unwrap()
            .file_type()
            .is_symlink());
    }
}

#[cfg(test)]
pub(super) mod verified_transfer_tests {
    use super::*;
    use crate::{
        ArchiveFormat, BuildVariant, PinnedProgramSpec, ProgramArchitecture, ProgramOs,
        ProgramTarget,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn fixture(path: &Path) -> (OfficialProgram, Vec<u8>, Vec<u8>) {
        let mut binary = vec![0; 64];
        binary[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        binary[16] = 2;
        binary[18] = 62;
        let mut writer = rawzip::ZipArchiveWriter::new(File::create(path).unwrap());
        {
            let (mut entry, config) = writer
                .new_file("root/verysync")
                .unix_permissions(0o100700)
                .start()
                .unwrap();
            let mut content = config.wrap(&mut entry);
            content.write_all(&binary).unwrap();
            let (_, descriptor) = content.finish().unwrap();
            entry.finish(descriptor).unwrap();
        }
        writer.finish().unwrap();
        let bytes = fs::read(path).unwrap();
        let asset = pinned_asset(&bytes, &binary, Sha256::digest(&bytes).into());
        (asset, bytes, binary)
    }

    fn pinned_asset(bytes: &[u8], binary: &[u8], digest: [u8; 32]) -> OfficialProgram {
        OfficialProgram::from_pinned_manifest(
            PinnedProgramSpec::new(
                crate::PinnedVersion::new("v2.33.2").unwrap(),
                ProgramTarget::new(
                    ProgramOs::Linux,
                    ProgramArchitecture::Amd64,
                    BuildVariant::Standard,
                ),
                "https://example.invalid/root.zip".parse().unwrap(),
                bytes.len() as u64,
                crate::internal::hex_digest::encode_lower(&digest),
                ArchiveFormat::Zip,
                "verysync".into(),
            )
            .with_binary_sha256(format!("{:x}", Sha256::digest(binary))),
        )
        .unwrap()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cache_commit_rollback() {
        check_cache_rollback(|_| {}).await;
    }

    pub(in crate::managed) async fn check_cache_rollback(check_pin: fn(&Path)) {
        let temp = tempfile::tempdir().unwrap();
        let root = native::private_test_directory(temp.path());
        let input = root.join("input");
        let preparing = root.join("preparing-test");
        let generation = root.join("generation-test");
        let index = root.join("index.json");
        let (asset, _, binary) = fixture(&input);
        fs_safe::PrivateStage::write(&index, b"old")
            .unwrap()
            .replace(&index)
            .unwrap();
        let mut prepared = crate::managed::LocalArchiveOptions::new(
            asset,
            crate::LocalAbsolutePath::parse(&input).unwrap(),
            crate::LocalAbsolutePath::parse(&preparing).unwrap(),
        )
        .unwrap()
        .0
        .cache_lease(Arc::new(()))
        .prepare()
        .await
        .unwrap();
        let peer = native::Directory::walk(&root).unwrap();
        check_pin(&root);
        check_pin(&preparing);
        prepared
            .persist_cache_provenance("provenance.json", b"new")
            .unwrap();
        check_pin(&root);
        check_pin(&preparing);
        #[cfg(windows)]
        {
            // An independent source pin denies the move. The parent must be
            // strict again and rollback must recover the original source.
            let held = native::Directory::walk(&preparing).unwrap();
            assert!(prepared.bind_generation(&generation).is_err());
            check_pin(&root);
            assert!(!generation.try_exists().unwrap());
            drop(held);
            check_pin(&preparing);
        }
        prepared.bind_generation(&generation).unwrap();
        assert!(!preparing.try_exists().unwrap());
        peer.verify().unwrap();
        let check_pins = || {
            check_pin(&root);
            check_pin(&generation);
        };
        check_pins();
        let stage = fs_safe::PrivateStage::write(&index, b"new").unwrap();
        prepared.replace_in_cache_parent(stage, &index).unwrap();
        check_pins();
        assert_eq!(fs::read(&index).unwrap(), b"new");
        assert_eq!(
            fs::read(generation.join("provenance.json")).unwrap(),
            b"new"
        );
        assert_eq!(fs::read(prepared.program().path()).unwrap(), binary);
        drop(prepared);
        assert!(!generation.try_exists().unwrap());
    }

    #[cfg(windows)]
    pub(in crate::managed) async fn prepare_same_directory(root: &Path, check_pins: fn(&Path)) {
        let external = root.join("input");
        let dest = root.join("dest");
        let (asset, bytes, binary) = fixture(&external);
        let mut options = crate::managed::LocalArchiveOptions::new(
            asset.clone(),
            crate::LocalAbsolutePath::parse(&external).unwrap(),
            crate::LocalAbsolutePath::parse(&dest).unwrap(),
        )
        .unwrap()
        .retain_archive_in(crate::LocalAbsolutePath::parse(&dest).unwrap())
        .unwrap();
        options.0.after_verify = Some(check_pins);
        // Keep the original staging pins alive for the post-publication probe.
        let mut prepared = options.0.cache_lease(Arc::new(())).prepare().await.unwrap();
        check_pins(&external);
        prepared.retain_in_cache();
        assert_eq!(fs::read(prepared.program().path()).unwrap(), binary);
        assert_eq!(
            fs::read(dest.join(asset.archive_filename())).unwrap(),
            bytes
        );
    }

    #[tokio::test]
    async fn local_mutation_after_hash_cannot_change_extraction_or_retention() {
        let temp = tempfile::tempdir().unwrap();
        let root = native::private_test_directory(temp.path());
        let external = root.join("input");
        let (asset, bytes, binary) = fixture(&external);
        let mut options = crate::managed::LocalArchiveOptions::new(
            asset.clone(),
            crate::LocalAbsolutePath::parse(&external).unwrap(),
            crate::LocalAbsolutePath::parse(root.join("dest")).unwrap(),
        )
        .unwrap()
        .retain_archive_in(crate::LocalAbsolutePath::parse(&root).unwrap())
        .unwrap();
        assert!(crate::LocalAbsolutePath::parse(root.join("./input")).is_err());
        options.0.after_verify = Some(|path| fs::write(path, b"untrusted replacement").unwrap());
        let prepared = options.prepare().await.unwrap();
        assert_eq!(fs::read(&external).unwrap(), b"untrusted replacement");
        assert_eq!(fs::read(prepared.program().path()).unwrap(), binary);
        let retained = root.join("root.zip");
        assert_eq!(fs::read(&retained).unwrap(), bytes);
        assert!(!root.join("archive.part").exists());
        let dest = root.join("collision");
        let retry = crate::managed::LocalArchiveOptions::new(
            asset,
            crate::LocalAbsolutePath::parse(&external).unwrap(),
            crate::LocalAbsolutePath::parse(&dest).unwrap(),
        )
        .unwrap()
        .retain_archive_in(crate::LocalAbsolutePath::parse(&root).unwrap())
        .unwrap();
        assert!(retry.clone().prepare().await.is_err());
        assert!(!dest.exists());
        fs::write(&external, &bytes).unwrap();
        fs::write(&retained, b"existing").unwrap();
        assert!(retry.prepare().await.is_err());
        assert_eq!(fs::read(retained).unwrap(), b"existing");
        assert!(!dest.exists());
    }

    async fn listener() -> (TcpListener, crate::releases::DownloadSourceUrl) {
        let server = crate::internal::test_net::bind_loopback_excluding_default_async()
            .await
            .unwrap();
        let url = format!("http://{}/root.zip", server.local_addr().unwrap())
            .parse()
            .unwrap();
        (server, url)
    }
    async fn serve(server: TcpListener, bytes: Vec<u8>, attempts: usize, truncate: bool) {
        for _ in 0..attempts {
            respond_once(&server, &bytes, truncate).await;
        }
    }

    async fn respond_once(server: &TcpListener, bytes: &[u8], truncate: bool) {
        let (mut stream, _) = server.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            assert!(request.len() < 16 * 1024);
            request.push(stream.read_u8().await.unwrap());
        }
        assert!(request.starts_with(b"GET /root.zip HTTP/1.1\r\n"));
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bytes.len()
        );
        stream.write_all(header.as_bytes()).await.unwrap();
        stream
            .write_all(if truncate { &bytes[..20] } else { bytes })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn valid_archive_requires_the_exact_digest_without_retry_or_mirror() {
        let temp = tempfile::tempdir().unwrap();
        let root = native::private_test_directory(temp.path());
        let (asset, bytes, binary) = fixture(&root.join("input"));
        let mut wrong = asset.archive_sha256();
        wrong[0] ^= 1;
        let mismatched = pinned_asset(&bytes, &binary, wrong);

        for (name, pin) in [("verified", asset), ("rejected", mismatched)] {
            let destination = root.join(name);
            let (primary, url) = listener().await;
            let (mirror, fallback) = listener().await;
            let transfer =
                DownloadOptions::new(pin, crate::LocalAbsolutePath::parse(&destination).unwrap())
                    .unwrap()
                    .source_url(url)
                    .fallback_sources([fallback])
                    .unwrap()
                    .prepare();
            // Keep both leases through client completion, including queued connections.
            let result = tokio::time::timeout(Duration::from_secs(5), async {
                let (_, result) = tokio::join!(respond_once(&primary, &bytes, false), transfer);
                result
            })
            .await
            .expect("one primary exchange must complete without another response");
            for listener in [primary, mirror] {
                let socket = listener.into_std().unwrap();
                assert_eq!(
                    socket.accept().unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
            }
            let target = destination.join("verysync");
            if name == "verified" {
                let program = result.unwrap();
                assert_eq!(program.program().path(), target);
                assert_eq!(fs::read(&target).unwrap(), binary);
                let entries = fs::read_dir(&destination)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .collect::<Vec<_>>();
                assert_eq!(entries, [target]);
            } else {
                assert!(matches!(result, Err(Error::InvalidArtifact { .. })));
                assert!(!target.try_exists().unwrap());
                assert!(!destination.try_exists().unwrap());
            }
        }
    }

    #[tokio::test]
    async fn transient_retries_reset_partial_bytes_and_only_then_use_a_mirror() {
        let temp = tempfile::tempdir().unwrap();
        let root = native::private_test_directory(temp.path());
        let (asset, bytes, binary) = fixture(&root.join("input"));
        let (primary, url) = listener().await;
        let (mirror, fallback) = listener().await;
        let first = tokio::spawn(serve(primary, bytes.clone(), 4, true));
        let second = tokio::spawn(serve(mirror, bytes.clone(), 1, false));
        let prepared = DownloadOptions::new(
            asset.clone(),
            crate::LocalAbsolutePath::parse(root.join("success")).unwrap(),
        )
        .unwrap()
        .source_url(url.clone())
        .fallback_sources([fallback.clone()])
        .unwrap()
        .retain_archive_in(crate::LocalAbsolutePath::parse(&root).unwrap())
        .unwrap()
        .prepare()
        .await
        .unwrap();
        first.await.unwrap();
        second.await.unwrap();
        assert_eq!(fs::read(prepared.program().path()).unwrap(), binary);
        assert_eq!(fs::read(root.join("root.zip")).unwrap(), bytes);
        let failed = DownloadOptions::new(
            asset.clone(),
            crate::LocalAbsolutePath::parse(root.join("failed")).unwrap(),
        )
        .unwrap()
        .source_url(url)
        .fallback_sources([fallback])
        .unwrap()
        .prepare()
        .await;
        assert!(matches!(failed, Err(Error::Transport { .. })));
        let (primary, url) = listener().await;
        let (unused, fallback) = listener().await;
        let server = tokio::spawn(serve(primary, vec![0; bytes.len()], 1, false));
        let bad = DownloadOptions::new(
            asset,
            crate::LocalAbsolutePath::parse(root.join("bad")).unwrap(),
        )
        .unwrap()
        .source_url(url)
        .fallback_sources([fallback])
        .unwrap()
        .prepare()
        .await;
        server.await.unwrap();
        assert!(matches!(bad, Err(Error::InvalidArtifact { .. })));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), unused.accept())
                .await
                .is_err()
        );
        assert!(!root.join("bad").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn archive_paths_reject_linked_leaves_and_ancestors() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let actual = native::private_test_directory(root);
        let input = actual.join("input");
        let (asset, _, _) = fixture(&input);
        let retention = actual.join("ret");
        native::create_directory(&retention).unwrap();
        let alias = root.join("alias");
        symlink(&actual, &alias).unwrap();
        symlink(&input, root.join("leaf")).unwrap();
        symlink(&retention, root.join("linked-ret")).unwrap();
        let out = root.join("out");
        for (source, destination, retain) in [
            (alias.join("input"), out.clone(), retention.clone()),
            (root.join("leaf"), out.clone(), retention.clone()),
            (input.clone(), alias.join("ret/out"), retention.clone()),
            (input.clone(), alias.clone(), retention.clone()),
            (input.clone(), out.clone(), alias.join("ret")),
            (input.clone(), out.clone(), root.join("linked-ret")),
        ] {
            assert!(crate::managed::LocalArchiveOptions::new(
                asset.clone(),
                crate::LocalAbsolutePath::parse(source).unwrap(),
                crate::LocalAbsolutePath::parse(destination).unwrap()
            )
            .unwrap()
            .retain_archive_in(crate::LocalAbsolutePath::parse(retain).unwrap())
            .unwrap()
            .prepare()
            .await
            .is_err());
            assert!(!out.exists());
            assert_eq!(fs::read_dir(&retention).unwrap().count(), 0);
        }
        #[cfg(target_os = "macos")]
        {
            assert!(std::process::Command::new("/bin/chmod")
                .args([
                    "+a",
                    "everyone allow list,read,directory_inherit,file_inherit"
                ])
                .arg(&retention)
                .status()
                .unwrap()
                .success());
            assert!(crate::managed::LocalArchiveOptions::new(
                asset,
                crate::LocalAbsolutePath::parse(&input).unwrap(),
                crate::LocalAbsolutePath::parse(&out).unwrap()
            )
            .unwrap()
            .retain_archive_in(crate::LocalAbsolutePath::parse(&retention).unwrap())
            .unwrap()
            .prepare()
            .await
            .is_err());
            assert_eq!(fs::read_dir(&retention).unwrap().count(), 0);
            assert!(!out.exists());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn replacing_an_ancestor_cannot_redirect_reads_publication_or_cleanup() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let actual = native::private_test_directory(root);
        let redirected = root.join("redirected");
        native::create_directory(&redirected).unwrap();
        let input = actual.join("input");
        let (asset, bytes, _) = fixture(&input);
        fs::write(redirected.join("input"), b"other").unwrap();
        let pinned = native::Directory::walk(&actual).unwrap();
        let (stage, file) = DownloadStage::temporary(&pinned).unwrap();
        drop(file);
        let mut options = crate::managed::LocalArchiveOptions::new(
            asset,
            crate::LocalAbsolutePath::parse(input).unwrap(),
            crate::LocalAbsolutePath::parse(actual.join("out")).unwrap(),
        )
        .unwrap();
        options.0.after_verify = Some(|path| {
            let parent = path.parent().unwrap();
            let root = parent.parent().unwrap();
            fs::rename(parent, root.join("moved")).unwrap();
            symlink(root.join("redirected"), parent).unwrap();
        });
        assert!(options.prepare().await.is_err());
        let mut observed = Vec::new();
        pinned
            .open_regular_in(Path::new("input"))
            .unwrap()
            .read_to_end(&mut observed)
            .unwrap();
        assert_eq!(observed, bytes);
        assert!(stage.publish_new(Path::new("retained")).is_err());
        assert_eq!(fs::read_dir(&redirected).unwrap().count(), 1);
        assert_eq!(fs::read_dir(root.join("moved")).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn owner_io_failure_before_and_after_readiness_never_retries() {
        let temp = tempfile::tempdir().unwrap();
        let (asset, bytes, _) = fixture(&temp.path().join("input"));
        for ready in [false, true] {
            let (server, url) = listener().await;
            let mut options = DownloadOptions::new(
                asset.clone(),
                crate::LocalAbsolutePath::parse(temp.path().join("output")).unwrap(),
            )
            .unwrap()
            .source_url(url.clone())
            .fallback_sources([url])
            .unwrap();
            options.fail_after_ready = Some(ready);
            let result = if ready {
                let (result, ()) =
                    tokio::join!(options.prepare(), respond_once(&server, &bytes, false));
                result
            } else {
                options.prepare().await
            };
            assert!(
                matches!(result, Err(Error::LocalIo { source, .. }) if source.raw_os_error() == Some(28))
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(30), server.accept())
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn oversized_redirect_headers_stop_before_following_location() {
        let temp = tempfile::tempdir().unwrap();
        let (asset, _, _) = fixture(&temp.path().join("input"));
        let (server, url) = listener().await;
        let options = DownloadOptions::new(
            asset,
            crate::LocalAbsolutePath::parse(temp.path().join("out")).unwrap(),
        )
        .unwrap()
        .source_url(url);
        let serve = async {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut request = [0; 4096];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            let response = format!("HTTP/1.1 302 Found\r\nLocation: /next\r\nX-Padding: {}\r\nContent-Length: 0\r\n\r\n", "x".repeat(65536));
            stream.write_all(response.as_bytes()).await.unwrap();
        };
        let (result, ()) = tokio::join!(options.prepare(), serve);
        assert!(
            matches!(
                result,
                Err(Error::LimitExceeded {
                    resource: crate::LimitResource::ResponseHeaderBytes,
                    ..
                })
            ),
            "{result:?}"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(30), server.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn redirect_policy_checks_raw_location_before_the_next_get() {
        let temp = tempfile::tempdir().unwrap();
        let (asset, bytes, _) = fixture(&temp.path().join("input"));
        for (i, (location, count)) in [
            ("/next#x", 1),
            ("#anchor", 1),
            ("/next#", 1),
            ("/next?q=1", 1),
            ("http://127.0.0.1:1/next", 1),
            ("http://user@HOST/next", 1),
            ("/loop", 4),
            ("/next%23anchor", 2),
            ("/next", 2),
        ]
        .into_iter()
        .enumerate()
        {
            let (server, url) = listener().await;
            let target = location.replace("HOST", &server.local_addr().unwrap().to_string());
            let body = bytes.clone();
            let responder = tokio::spawn(async move {
                let mut paths = Vec::new();
                loop {
                    let (mut stream, _) = server.accept().await.unwrap();
                    let mut request = [0; 4096];
                    let n = stream.read(&mut request).await.unwrap();
                    let request = std::str::from_utf8(&request[..n]).unwrap();
                    paths.push(request.split_whitespace().nth(1).unwrap().to_owned());
                    if paths.len() == 1 || location == "/loop" {
                        stream.write_all(format!("HTTP/1.1 302 Found\r\nLocation: {target}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
                    } else {
                        stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).as_bytes()).await.unwrap();
                        stream.write_all(&body).await.unwrap();
                    }
                    if paths.len() == count {
                        return paths;
                    }
                }
            });
            let result = DownloadOptions::new(
                asset.clone(),
                crate::LocalAbsolutePath::parse(temp.path().join(i.to_string())).unwrap(),
            )
            .unwrap()
            .source_url(url)
            .prepare()
            .await;
            if count == 2 {
                assert!(result.is_ok());
            } else {
                assert!(
                    matches!(result, Err(Error::Http { .. })),
                    "{location} {result:?}"
                );
            }
            let paths = responder.await.unwrap();
            assert_eq!(paths[0], "/root.zip");
            if count > 1 {
                assert_eq!(paths[1], location);
            }
        }
    }
}

#[test]
fn prepared_program_debug_omits_executable_digest() -> Result<()> {
    let program = LocalProgram::new(crate::LocalAbsolutePath::new(
        std::env::temp_dir().join("program"),
    )?)
    .expected_sha256([171; 32]);
    let prepared = PreparedProgram {
        program,
        asset: crate::releases::official_programs()?.remove(0),
        executable_sha256: [171; 32],
        cache_owner: None,
    };
    super::assert_digest_redacted(&prepared);
    Ok(())
}
