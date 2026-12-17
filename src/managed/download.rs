//! Explicit bounded transfers; a short-lived native owner survives future/runtime cancellation.

use super::{archive, native};
use crate::internal::{fs_safe::PrivateStage, http::validate_source, retry::retryable_download};
use crate::{Error, LocalProgram, OfficialProgram, Result};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Seek, Write},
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
fn validate_path(path: &Path) -> Result<()> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if !path.is_absolute()
        || path.file_name().is_none()
        || bytes.contains(&0)
        || bytes
            .split(|&b| b == b'/' || cfg!(windows) && b == b'\\')
            .any(|part| matches!(part, b"." | b".."))
    {
        return Err(rejected(
            "expected an absolute path without dot components or NUL",
        ));
    }
    Ok(())
}
impl DownloadOptions {
    /// Copy a local archive into private staging. No network source is consulted.
    pub fn from_local_archive(
        asset: OfficialProgram,
        archive_path: impl Into<PathBuf>,
        destination: impl Into<PathBuf>,
    ) -> Result<Self> {
        let path = archive_path.into();
        validate_path(&path)?;
        let mut options = Self::new(asset, destination)?;
        options.local = Some(path);
        Ok(options)
    }
    /// Select ordered mirrors for transient transfer failures only. All pins remain mandatory.
    pub fn fallback_sources(mut self, sources: impl IntoIterator<Item = Url>) -> Result<Self> {
        self.require_network()?;
        self.fallbacks = sources.into_iter().collect();
        for source in &self.fallbacks {
            validate_source(source)?;
        }
        Ok(self)
    }
    fn require_network(&self) -> Result<()> {
        if self.local.is_some() {
            return Err(rejected("local archives cannot use network sources"));
        }
        Ok(())
    }
    /// Preserve verified bytes in an existing directory. Any filename collision fails closed.
    pub fn retain_archive_in(mut self, directory: impl Into<PathBuf>) -> Result<Self> {
        let path = directory.into();
        validate_path(&path)?;
        self.retention = Some(path);
        Ok(self)
    }
    async fn transfer(&self, sender: &mpsc::SyncSender<Message>) -> Result<()> {
        let mut first = None;
        for source in std::iter::once(&self.source).chain(&self.fallbacks) {
            for attempt in 0..=3 {
                if first.is_some() {
                    send(sender, Message::Reset).await?;
                }
                match self.get(source.clone(), sender).await {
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
    async fn get(&self, source: Url, sender: &mpsc::SyncSender<Message>) -> Result<()> {
        let mut response = crate::internal::http::download_client(source.clone())?
            .get(source)
            .send()
            .await
            .map_err(transport)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(Error::DownloadHttp {
                status: response.status().as_u16(),
            });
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
        while let Some(chunk) = response.chunk().await.map_err(transport)? {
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
        if received != self.asset.archive_bytes() {
            return Err(rejected("source ended before the fixed archive size"));
        }
        Ok(())
    }

    /// Prepare one fixed official asset in a new directory below an existing parent.
    /// Existing destinations are refused; this operation is not an implicit cache lookup.
    pub fn new(asset: OfficialProgram, destination: impl Into<PathBuf>) -> Result<Self> {
        let destination = destination.into();
        validate_path(&destination)?;
        Ok(Self {
            source: asset.download_url().clone(),
            local: None,
            fallbacks: Vec::new(),
            retention: None,
            #[cfg(test)]
            after_verify: None,
            asset,
            destination,
            timeout: Duration::from_secs(300),
            cache_lease: None,
        })
    }
    /// Bound the complete transfer, checksum and extraction operation.
    pub fn timeout(mut self, timeout: Duration) -> Result<Self> {
        if timeout.is_zero() || Instant::now().checked_add(timeout).is_none() {
            return Err(rejected("preparation deadline must be finite and nonzero"));
        }
        self.timeout = timeout;
        Ok(self)
    }
    /// Explicit mirror override, retaining the immutable official hash and size.
    /// HTTPS or literal loopback HTTP only; no userinfo, query or fragment.
    /// Ambient proxies are ignored, and redirects cannot change the source host.
    pub fn source_url(mut self, source: Url) -> Result<Self> {
        self.require_network()?;
        validate_source(&source)?;
        self.source = source;
        Ok(self)
    }
    pub(super) fn cache_lease(mut self, lease: Arc<dyn Send + Sync>) -> Self {
        self.cache_lease = Some(lease);
        self
    }
    /// Download, verify the complete archive and extract only its exact regular executable.
    /// Dropping this future cancels its native file owner without depending on Tokio shutdown.
    /// Cancellation racing the final commit can leave a complete verified destination;
    /// an existing destination is always refused on a subsequent call.
    pub async fn prepare(self) -> Result<PreparedProgram> {
        tokio::runtime::Handle::try_current()
            .map_err(|_| rejected("preparation requires a Tokio runtime with I/O and timers"))?;
        let timeout = self.timeout;
        let cancelled = Arc::new(AtomicBool::new(false));
        let _cancel = Cancel(cancelled.clone());
        let (sender, receiver) = mpsc::sync_channel(2);
        let (ready_tx, ready_rx) = oneshot::channel();
        let (result_tx, result_rx) = oneshot::channel();
        let worker_options = self.clone();
        std::thread::Builder::new()
            .name("verysync-prepare".into())
            .spawn(move || {
                let result = worker(worker_options, receiver, cancelled, ready_tx);
                let _ = result_tx.send(result);
            })
            .map_err(|source| io("start program preparation owner", source))?;
        tokio::time::timeout(timeout, async move {
            ready_rx
                .await
                .map_err(|_| rejected("preparation owner ended before readiness"))??;
            if self.local.is_none() {
                self.transfer(&sender).await?;
                send(&sender, Message::Finish).await?;
            }
            drop(sender);
            result_rx
                .await
                .map_err(|_| rejected("preparation owner ended without a result"))?
        })
        .await
        .map_err(|_| Error::Timeout {
            operation: "prepare fixed program",
        })?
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
            .field("asset", &self.asset)
            .field("executable_sha256", &self.executable_sha256)
            .finish()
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
    pub(super) fn retain_in_cache(&mut self) {
        if let Some(owner) = &mut self.cache_owner {
            owner.retain_committed = true;
        }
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
            Err(mpsc::TrySendError::Disconnected(_)) => {
                return Err(rejected(
                    "preparation owner stopped accepting archive bytes",
                ))
            }
        }
    }
}
pub(super) fn rejected(reason: &'static str) -> Error {
    Error::DownloadRejected { reason }
}
pub(super) fn io(operation: &'static str, source: std::io::Error) -> Error {
    Error::LocalIo { operation, source }
}
fn transport(source: reqwest::Error) -> Error {
    Error::Transport {
        operation: "download fixed program",
        source: source.without_url(),
    }
}
struct Staging {
    directory: PathBuf,
    handle: Option<File>,
    #[cfg(unix)]
    identity: fs::Metadata,
    committed: bool,
    retain_committed: bool,
    executable_name: String,
    _cache_lease: Option<Arc<dyn Send + Sync>>,
}
impl Drop for Staging {
    fn drop(&mut self) {
        // Unix permits renaming an open directory. Never clean a substituted path.
        let Ok(metadata) = fs::symlink_metadata(&self.directory) else {
            return;
        };
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes()
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                != 0
            {
                return;
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.dev() != self.identity.dev() || metadata.ino() != self.identity.ino() {
                return;
            }
        }
        // The retained Windows directory handle denies rename/replacement until cleanup.
        let _ = fs::remove_file(self.directory.join("archive.part"));

        if self.committed && !self.retain_committed {
            let _ = fs::remove_file(self.directory.join(&self.executable_name));
        }
        drop(self.handle.take());
        if !self.committed || !self.retain_committed {
            let _ = fs::remove_dir(&self.directory);
        }
    }
}
fn open_input(path: &Path, cancelled: &AtomicBool, deadline: Instant) -> Result<File> {
    let mut retries = 0;
    loop {
        check(cancelled, deadline)?;
        let error = match native::open_observed_resource(path, false) {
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
    ready: oneshot::Sender<Result<()>>,
) -> Result<PreparedProgram> {
    let deadline = Instant::now()
        .checked_add(options.timeout)
        .ok_or_else(|| rejected("invalid preparation deadline"))?;
    let parent = options
        .destination
        .parent()
        .ok_or_else(|| rejected("missing destination parent"))?;
    let parent_metadata =
        fs::symlink_metadata(parent).map_err(|e| io("inspect preparation parent", e))?;
    if !parent_metadata.is_dir() || parent_metadata.file_type().is_symlink() {
        return Err(rejected(
            "preparation parent must be an existing regular directory",
        ));
    }
    match native::create_directory(&options.destination) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = ready.send(Err(rejected("destination already exists")));
            return Err(rejected("destination already exists"));
        }
        Err(e) => {
            let _ = ready.send(Err(io("create private preparation directory", e)));
            return Err(rejected("private destination creation failed"));
        }
    }
    let handle = native::retain_private_directory(&options.destination)
        .map_err(|e| io("retain private preparation directory", e))?;
    let mut staging = Staging {
        directory: options.destination.clone(),
        #[cfg(unix)]
        identity: handle
            .metadata()
            .map_err(|e| io("record preparation directory identity", e))?,
        handle: Some(handle),
        committed: false,
        retain_committed: options.cache_lease.is_none(),
        executable_name: options.asset.executable_name().to_owned(),
        _cache_lease: options.cache_lease.clone(),
    };
    let archive_path = staging.directory.join("archive.part");
    let mut archive =
        native::create_private(&archive_path).map_err(|e| io("create partial archive", e))?;
    ready
        .send(Ok(()))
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
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(rejected("archive transfer was interrupted"))
                }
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
        PrivateStage::create(&staging.directory).map_err(|e| io("create partial executable", e))?;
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
    if let Some(directory) = &options.retention {
        let _directory = native::open_observed_resource(directory, true)
            .map_err(|e| io("open retention directory", e))?;
        archive
            .rewind()
            .map_err(|e| io("rewind archive for retention", e))?;
        let (stage, mut retained) =
            PrivateStage::create(directory).map_err(|e| io("stage retained archive", e))?;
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
            .publish_new(&directory.join(options.asset.archive_filename()))
            .map_err(|e| io("publish retained archive without replacement", e))?;
    } else {
        drop(archive);
    }
    check(&cancelled, deadline)?;
    let final_path = staging.directory.join(options.asset.executable_name());
    program_stage
        .publish_new(&final_path)
        .map_err(|e| io("commit verified executable without replacement", e))?;
    staging.committed = true;
    // A cache transaction retains this exact directory owner until its index
    // commits. Dropping an unconsumed result still cleans its private generation.
    let cache_owner = if options.cache_lease.is_some() {
        fs::remove_file(&archive_path)
            .map_err(|e| io("remove verified cache archive staging file", e))?;

        Some(staging)
    } else {
        None
    };
    Ok(PreparedProgram {
        program: LocalProgram::new(final_path)?.expected_sha256(executable_sha256),
        asset: options.asset,
        executable_sha256,
        cache_owner,
    })
}
pub(super) fn check(cancelled: &AtomicBool, deadline: Instant) -> Result<()> {
    if cancelled.load(Ordering::Acquire) {
        return Err(rejected("preparation was cancelled"));
    }
    if Instant::now() >= deadline {
        return Err(Error::Timeout {
            operation: "prepare fixed program",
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
        let handle = native::retain_private_directory(&directory).unwrap();
        let guard = Staging {
            directory: directory.clone(),
            identity: handle.metadata().unwrap(),
            handle: Some(handle),
            committed: false,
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
mod verified_transfer_tests {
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
        let asset = OfficialProgram::from_pinned_manifest(PinnedProgramSpec {
            version: "v2.33.2".into(),
            target: ProgramTarget::new(
                ProgramOs::Linux,
                ProgramArchitecture::Amd64,
                BuildVariant::Standard,
            ),
            url: "https://example.invalid/root.zip".parse().unwrap(),
            archive_bytes: bytes.len() as u64,
            archive_sha256: format!("{:x}", Sha256::digest(&bytes)),
            binary_sha256: Some(format!("{:x}", Sha256::digest(&binary))),
            format: ArchiveFormat::Zip,
            executable_name: "verysync".into(),
        })
        .unwrap();
        (asset, bytes, binary)
    }

    #[tokio::test]
    async fn local_mutation_after_hash_cannot_change_extraction_or_retention() {
        let temp = tempfile::tempdir().unwrap();
        let root = native::private_test_directory(temp.path());
        let external = root.join("input");
        let (asset, bytes, binary) = fixture(&external);
        let mut options =
            DownloadOptions::from_local_archive(asset.clone(), &external, root.join("dest"))
                .unwrap()
                .retain_archive_in(&root)
                .unwrap();
        assert!(options
            .clone()
            .fallback_sources([asset.download_url().clone()])
            .is_err());
        assert!(options
            .clone()
            .source_url(asset.download_url().clone())
            .is_err());
        assert!(DownloadOptions::from_local_archive(
            asset.clone(),
            root.join("./input"),
            root.join("dest")
        )
        .is_err());
        options.after_verify = Some(|path| fs::write(path, b"untrusted replacement").unwrap());
        let prepared = options.prepare().await.unwrap();
        assert_eq!(fs::read(&external).unwrap(), b"untrusted replacement");
        assert_eq!(fs::read(prepared.program().path()).unwrap(), binary);
        let retained = root.join("root.zip");
        assert_eq!(fs::read(&retained).unwrap(), bytes);
        assert!(!root.join("archive.part").exists());
        let dest = root.join("collision");
        let retry = DownloadOptions::from_local_archive(asset, &external, &dest)
            .unwrap()
            .retain_archive_in(&root)
            .unwrap();
        assert!(retry.clone().prepare().await.is_err());
        assert!(!dest.exists());
        fs::write(&external, &bytes).unwrap();
        fs::write(&retained, b"existing").unwrap();
        assert!(retry.prepare().await.is_err());
        assert_eq!(fs::read(retained).unwrap(), b"existing");
        assert!(!dest.exists());
    }

    async fn listener() -> (TcpListener, Url) {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/root.zip", server.local_addr().unwrap())
            .parse()
            .unwrap();
        (server, url)
    }
    async fn serve(server: TcpListener, bytes: Vec<u8>, attempts: usize, truncate: bool) {
        for _ in 0..attempts {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).await.unwrap();
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bytes.len()
            );
            stream.write_all(header.as_bytes()).await.unwrap();
            stream
                .write_all(if truncate { &bytes[..20] } else { &bytes })
                .await
                .unwrap();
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
        let prepared = DownloadOptions::new(asset.clone(), root.join("success"))
            .unwrap()
            .source_url(url.clone())
            .unwrap()
            .fallback_sources([fallback.clone()])
            .unwrap()
            .retain_archive_in(&root)
            .unwrap()
            .prepare()
            .await
            .unwrap();
        first.await.unwrap();
        second.await.unwrap();
        assert_eq!(fs::read(prepared.program().path()).unwrap(), binary);
        assert_eq!(fs::read(root.join("root.zip")).unwrap(), bytes);
        let failed = DownloadOptions::new(asset.clone(), root.join("failed"))
            .unwrap()
            .source_url(url)
            .unwrap()
            .fallback_sources([fallback])
            .unwrap()
            .prepare()
            .await;
        assert!(matches!(failed, Err(Error::Transport { .. })));
        let (primary, url) = listener().await;
        let (unused, fallback) = listener().await;
        let server = tokio::spawn(serve(primary, vec![0; bytes.len()], 1, false));
        let bad = DownloadOptions::new(asset, root.join("bad"))
            .unwrap()
            .source_url(url)
            .unwrap()
            .fallback_sources([fallback])
            .unwrap()
            .prepare()
            .await;
        server.await.unwrap();
        assert!(matches!(bad, Err(Error::DownloadRejected { .. })));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), unused.accept())
                .await
                .is_err()
        );
        assert!(!root.join("bad").exists());
    }
}
