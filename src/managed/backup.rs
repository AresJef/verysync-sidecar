//! Bounded offline state copies; partial destinations are retained, not erased.
use super::{io_error, native, state, ManagedInstance};
use crate::internal::{
    limits::MAX_BACKUP_PENDING_NAME_BYTES,
    worker_pool::{self, WorkerError},
};
use crate::{DeviceId, Error, ProgramInfo, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt, fs,
    io::{self, BufReader, BufWriter, Read, Seek, Write},
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime},
};

mod retention;
pub use retention::{
    apply_state_copy_cleanup, inspect_state_copies, preview_state_copy_cleanup,
    StateCopyCleanupPlan, StateCopyCleanupResult, StateCopyEntry, StateCopyInventory,
    StateCopyKind, StateCopyPolicy, StateCopyRecoveryWitness,
};

const MANIFEST: &str = "manifest.json";
const INCOMPLETE: &str = ".snapshot-incomplete";
const MAX_MANIFEST: u64 = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 100_000;

fn linked(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

/// Explicit new destination and resource limits for an offline state snapshot.
#[derive(Clone)]
pub struct StateBackupOptions {
    destination: PathBuf,
    max_bytes: u64,
    max_entries: usize,
    timeout: Duration,
}
impl StateBackupOptions {
    /// Require a new absolute destination. Defaults: 1 GiB of file data, 65,536
    /// entries and a 120-second cooperative copy deadline. No I/O occurs here.
    ///
    /// # Errors
    ///
    /// Currently infallible with a validated `LocalAbsolutePath`. Construction performs no I/O.
    pub fn new(destination: crate::LocalAbsolutePath) -> Result<Self> {
        let destination = destination.into_path_buf();
        Ok(Self {
            destination,
            max_bytes: 1 << 30,
            max_entries: 65_536,
            timeout: Duration::from_secs(120),
        })
    }
    /// Set the positive total file-content bound; copies use a 64-KiB buffer.
    pub fn max_total_bytes(mut self, bytes: crate::ByteLimit) -> Self {
        self.max_bytes = bytes.get();
        self
    }
    /// Set a positive entry bound, at most 100,000 files and directories.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` outside 1 through 100,000 entries.
    pub fn max_entries(mut self, entries: usize) -> Result<Self> {
        if entries == 0 || entries > MAX_ENTRIES {
            return Err(Error::InvalidInput {
                reason: "the entry bound must be between 1 and 100000",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!(
                    "StateBackupOptions::max_entries",
                    Validate,
                    Some("entries")
                ),
            });
        }
        self.max_entries = entries;
        Ok(self)
    }
    /// Set a positive cooperative deadline, checked between native I/O calls.
    pub fn timeout(mut self, timeout: crate::NonZeroTimeout) -> Self {
        self.timeout = timeout.as_duration();
        self
    }
}
impl fmt::Debug for StateBackupOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateBackupOptions")
            .field("max_bytes", &self.max_bytes)
            .field("max_entries", &self.max_entries)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// Snapshot metadata, distinct from a running/restored engine's readiness.
#[derive(Clone)]
pub struct StateBackupInfo {
    /// Exact SHA-256 of the complete bounded manifest; retain for later opening.
    pub manifest_sha256: [u8; 32],
    /// Identity of the last cleanly stopped source generation.
    pub device_id: DeviceId,
    /// Actual last ready source executable, not a downgrade-compatibility claim.
    pub source_program: ProgramInfo,
    /// Number of regular files copied.
    pub file_count: u64,
    /// Total actual file-content bytes copied.
    pub total_bytes: u64,
}
impl std::fmt::Debug for StateBackupInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateBackupInfo")
            .field("file_count", &self.file_count)
            .field("total_bytes", &self.total_bytes)
            .finish_non_exhaustive()
    }
}

/// An explicit private snapshot. Restore rechecks its pinned manifest and every
/// copied file hash; holding this value does not freeze external filesystem edits.
#[derive(Clone)]
pub struct StateBackup {
    directory: PathBuf,
    info: StateBackupInfo,
}
impl fmt::Debug for StateBackup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateBackup")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}
impl StateBackup {
    /// Borrow the canonical private snapshot directory, which contains secrets.
    pub fn directory(&self) -> &Path {
        &self.directory
    }
    /// Inspect recorded counts and manifest identity without I/O.
    pub fn info(&self) -> &StateBackupInfo {
        &self.info
    }
    /// Open an existing snapshot using a separately retained manifest SHA-256.
    /// This validates metadata; restoration verifies file content while copying.
    ///
    /// # Errors
    ///
    /// Check the private directory and trusted manifest digest if verification fails.
    /// Filesystem failures return `LocalIo`. The worker deadline can return `Timeout`.
    pub async fn open(
        directory: crate::LocalAbsolutePath,
        expected: [u8; 32],
        timeout: crate::NonZeroTimeout,
    ) -> Result<Self> {
        let timeout = timeout.as_duration();
        let directory = directory.into_path_buf();
        const ENTRY: crate::ErrorLocation = crate::ErrorLocation::new("StateBackup::open", None);
        worker(&ENTRY, timeout, move |control| {
            control.check()?;
            let (root, manifest, sha) = read_manifest(&directory, Some(expected))?;
            Ok(Self {
                directory: root,
                info: manifest.info(sha),
            })
        })
        .await
    }
    /// Copy into a new private state directory; never overwrite an existing
    /// destination or start a program. The copy retains identity/credentials.
    /// Coordinate the original identity's lifetime before starting the result.
    /// Partial/cancelled destinations retain an admission-blocking marker.
    ///
    /// # Errors
    ///
    /// Use a fresh destination and verify the backup before restoring. Check for
    /// partial output after `LocalIo` or `Timeout` before selecting another destination.
    pub async fn restore_to(
        &self,
        destination: crate::LocalAbsolutePath,
        timeout: crate::NonZeroTimeout,
    ) -> Result<PathBuf> {
        let timeout = timeout.as_duration();
        let destination = destination.into_path_buf();
        let source = self.directory.clone();
        let expected = self.info.manifest_sha256;
        const ENTRY: crate::ErrorLocation =
            crate::ErrorLocation::new("StateBackup::restore_to", None);
        worker(&ENTRY, timeout, move |control| {
            restore(&source, expected, &destination, control)
        })
        .await
    }
}

impl ManagedInstance {
    /// Snapshot only a known, normally stopped owned generation, holding both
    /// SDK and engine state locks. Synced folder payloads outside state are not
    /// copied. Writes never erase caller paths; partial destinations remain for
    /// diagnosis and cannot be opened as complete snapshots. Cancellation is
    /// cooperative; the private worker retains its locks until I/O has ended.
    ///
    /// # Errors
    ///
    /// A newer generation or an unconfirmed normal exit can prevent a snapshot.
    /// Check the state lease and destination after `LocalIo` or `Timeout`.
    pub async fn backup_state(&self, options: StateBackupOptions) -> Result<StateBackup> {
        if !self.state_ready_for_backup
            || !self.exit_snapshot().is_some_and(|e| {
                e.tree_stopped && e.state_released && !e.forced && e.code == Some(0)
            })
        {
            return Err(rejected("a known normally stopped generation is required"));
        }
        let source = self.state_directory().to_owned();
        let device = self.client().instance().device_id.clone();
        let program = self.program_info().clone();
        let generation = self.generation;
        const ENTRY: crate::ErrorLocation =
            crate::ErrorLocation::new("ManagedInstance::backup_state", None);
        worker(&ENTRY, options.timeout, move |control| {
            capture(&source, device, program, generation, options, control)
        })
        .await
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: PathBuf,
    directory: bool,
    bytes: u64,
    sha256: [u8; 32],
    modified: Option<SystemTime>,
    executable: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: u32,
    os: String,
    arch: String,
    device: DeviceId,
    program_version: String,
    program_sha256: [u8; 32],
    total_bytes: u64,
    entries: Vec<Entry>,
}
impl Manifest {
    fn info(&self, sha: [u8; 32]) -> StateBackupInfo {
        StateBackupInfo {
            manifest_sha256: sha,
            device_id: self.device.clone(),
            source_program: ProgramInfo {
                version: self.program_version.clone(),
                sha256: self.program_sha256,
            },
            file_count: self.entries.iter().filter(|e| !e.directory).count() as u64,
            total_bytes: self.total_bytes,
        }
    }
}

fn rejected(reason: &'static str) -> Error {
    Error::InvalidArtifact {
        reason,
        source: None,
        kind: crate::ArtifactKind::Backup,
        context: crate::error::context!("ManagedInstance::backup_state", Verify),
    }
}
fn absolute(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path.as_os_str().as_encoded_bytes().contains(&0)
        || path.components().any(|p| matches!(p, Component::ParentDir))
    {
        return Err(rejected(
            "destination must be an absolute native path without parent components",
        ));
    }
    Ok(())
}
fn deadline(timeout: Duration) -> Result<Instant> {
    if timeout.is_zero() {
        return Err(rejected("copy deadline must be positive"));
    }
    Instant::now()
        .checked_add(timeout)
        .ok_or(rejected("copy deadline is not representable"))
}
struct Control {
    cancel: Arc<AtomicBool>,
    deadline: Instant,
}
impl Control {
    fn check(&self) -> Result<()> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(rejected("state copy was cancelled"));
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Timeout {
                operation: "copy private state",
                source: None,
                context: crate::error::context!("ManagedInstance::backup_state", Receive),
            });
        }
        Ok(())
    }
}
struct CancelOnDrop(Arc<AtomicBool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
async fn worker<T: Send + 'static>(
    entry: &'static crate::ErrorLocation,
    timeout: Duration,
    work: impl FnOnce(&Control) -> Result<T> + Send + 'static,
) -> Result<T> {
    crate::error::request_scope(
        entry,
        run_copy(timeout, move |control| {
            super::blocking_work(entry, || work(control))()
        }),
    )
    .await
}

async fn run_copy<T: Send + 'static>(
    timeout: Duration,
    work: impl FnOnce(&Control) -> Result<T> + Send + 'static,
) -> Result<T> {
    let deadline = deadline(timeout)?;
    let cancel = Arc::new(AtomicBool::new(false));
    let _cancel = CancelOnDrop(cancel.clone());
    // Race admission against expiry exactly once. The pool stops waiting at
    // the deadline, but an admitted worker still owns the final write report.
    let claimed = Arc::new(AtomicBool::new(false));
    let admission = claimed.clone();
    let (sender, completion) = tokio::sync::oneshot::channel();
    let pool_result = worker_pool::run(deadline.into(), move || {
        if !admission.swap(true, Ordering::AcqRel) {
            let result = work(&Control { cancel, deadline });
            // Dropping the caller cancels work at the next control check.
            let _ = sender.send(result);
        }
    })
    .await;
    match pool_result {
        Ok(()) => {}
        Err(WorkerError::Timeout) if claimed.swap(true, Ordering::AcqRel) => {}
        Err(WorkerError::Timeout) => {
            return Err(Error::Timeout {
                operation: "copy private state",
                source: None,
                context: crate::error::context!("ManagedInstance::backup_state", Receive),
            })
        }
        Err(WorkerError::Spawn(source)) => {
            return Err(io_error("create private state-copy worker", source))
        }
        Err(WorkerError::Closed) => return Err(rejected("state-copy worker pool is closed")),
        Err(WorkerError::WorkerLost) => {
            return Err(rejected("state-copy worker ended without a result"))
        }
    }
    completion
        .await
        .map_err(|_| rejected("state-copy worker ended without a result"))?
}

fn canonical(path: &Path) -> std::io::Result<PathBuf> {
    #[cfg(windows)]
    {
        dunce::canonicalize(path)
    }
    #[cfg(not(windows))]
    {
        fs::canonicalize(path)
    }
}
fn private_root(path: &Path) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(path).map_err(|e| io_error("inspect snapshot root", e))?;
    if !meta.is_dir() || linked(&meta) {
        return Err(rejected("snapshot root must be a private directory"));
    }
    native::private_directory(path, &meta).map_err(|e| io_error("check snapshot privacy", e))?;
    canonical(path).map_err(|e| io_error("resolve snapshot root", e))
}
fn new_root(path: &Path, source: &Path) -> Result<PathBuf> {
    absolute(path)?;
    let parent = path
        .parent()
        .ok_or(rejected("destination parent is required"))?;
    let parent = canonical(parent).map_err(|e| io_error("resolve copy destination parent", e))?;
    let name = path
        .file_name()
        .ok_or(rejected("destination name is required"))?;
    let path = parent.join(name);
    if path.starts_with(source) {
        return Err(rejected("destination must be outside the source tree"));
    }
    native::create_directory(&path)
        .map_err(|e| io_error("create new private copy destination", e))?;
    Ok(path)
}
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut output =
        native::create_private(path).map_err(|e| io_error("create snapshot metadata", e))?;
    output
        .write_all(bytes)
        .map_err(|e| io_error("write snapshot metadata", e))?;
    output
        .sync_all()
        .map_err(|e| io_error("persist snapshot metadata", e))
}
fn relative(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() || path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(rejected("snapshot entry must have a relative name"));
    }
    let mut normalized = PathBuf::new();
    let mut depth = 0;
    for part in path.components() {
        let Component::Normal(name) = part else {
            return Err(rejected("snapshot entry escapes its root"));
        };
        let text = name
            .to_str()
            .ok_or(rejected("snapshot entry names must be UTF-8"))?;
        #[cfg(windows)]
        {
            let stem = text.split('.').next().unwrap_or("").to_ascii_uppercase();
            let device = ["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str())
                || ["COM", "LPT"].iter().any(|prefix| {
                    stem.strip_prefix(prefix).is_some_and(|s| {
                        [
                            "1", "2", "3", "4", "5", "6", "7", "8", "9", "\u{b9}", "\u{b2}",
                            "\u{b3}",
                        ]
                        .contains(&s)
                    })
                });
            if device || text.contains(':') || text.ends_with(['.', ' ']) {
                return Err(rejected("snapshot entry uses a reserved native name"));
            }
        }
        #[cfg(not(windows))]
        let _ = text;
        normalized.push(name);
        depth += 1;
    }
    if depth > 64 || normalized.as_os_str() != path.as_os_str() {
        return Err(rejected("snapshot entry is noncanonical or too deep"));
    }
    Ok(())
}
fn validate(manifest: &Manifest) -> Result<()> {
    if manifest.format != 1
        || manifest.os != std::env::consts::OS
        || manifest.arch != std::env::consts::ARCH
        || manifest.entries.len() > MAX_ENTRIES
    {
        return Err(rejected(
            "snapshot format or native target is not supported",
        ));
    }
    let mut names = BTreeMap::new();
    let mut total = 0u64;
    for entry in &manifest.entries {
        relative(&entry.path)?;
        if names
            .insert(entry.path.as_path(), entry.directory)
            .is_some()
        {
            return Err(rejected("snapshot has duplicate entry names"));
        }
        if entry.directory {
            if entry.bytes != 0
                || entry.sha256 != [0; 32]
                || entry.modified.is_some()
                || entry.executable
            {
                return Err(rejected("snapshot directory metadata is invalid"));
            }
        } else {
            if entry.modified.is_none() {
                return Err(rejected("snapshot file time is missing"));
            }
            total = total
                .checked_add(entry.bytes)
                .ok_or(rejected("snapshot byte count overflows"))?;
        }
    }
    for entry in &manifest.entries {
        for parent in entry
            .path
            .ancestors()
            .skip(1)
            .filter(|p| !p.as_os_str().is_empty())
        {
            if names.get(parent) != Some(&true) {
                return Err(rejected("snapshot parent directory is missing"));
            }
        }
    }
    if total != manifest.total_bytes {
        return Err(rejected("snapshot total byte count differs"));
    }
    for name in [
        state::MARKER,
        ".verysync-sidecar-identity",
        ".verysync-sidecar-configured",
        "key.pem",
        "cert.pem",
        "setting.dat",
    ] {
        if names.get(Path::new(name)) != Some(&false) {
            return Err(rejected("snapshot lacks required state resources"));
        }
    }
    let marker = manifest
        .entries
        .iter()
        .find(|e| e.path == Path::new(state::MARKER))
        .ok_or_else(|| rejected("snapshot lacks its state admission marker"))?;
    let hash: [u8; 32] = Sha256::digest(state::FORMAT).into();
    if marker.bytes != state::FORMAT.len() as u64 || marker.sha256 != hash {
        return Err(rejected("snapshot state admission marker differs"));
    }
    Ok(())
}
struct ManifestStream<T> {
    inner: T,
    hash: Sha256,
    bytes: u64,
}

impl<T> ManifestStream<T> {
    fn new(inner: T) -> Self {
        Self {
            inner,
            hash: Sha256::new(),
            bytes: 0,
        }
    }

    fn digest(self) -> Result<[u8; 32]> {
        if self.bytes > MAX_MANIFEST {
            return Err(rejected("snapshot manifest exceeds its bound"));
        }
        Ok(self.hash.finalize().into())
    }
}

impl<T: Read> Read for ManifestStream<T> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let limit = buffer.len().min((MAX_MANIFEST + 1 - self.bytes) as usize);
        let count = self.inner.read(&mut buffer[..limit])?;
        self.hash.update(&buffer[..count]);
        self.bytes += count as u64;
        Ok(count)
    }
}

impl<T: Write> Write for ManifestStream<T> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.len() as u64 > MAX_MANIFEST - self.bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot manifest exceeds its bound",
            ));
        }
        let count = self.inner.write(buffer)?;
        self.hash.update(&buffer[..count]);
        self.bytes += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn write_manifest(root: &Path, manifest: &Manifest) -> Result<[u8; 32]> {
    let file = native::create_private(&root.join(MANIFEST))
        .map_err(|e| io_error("create snapshot manifest", e))?;
    let mut output = ManifestStream::new(&file);
    {
        let mut writer = BufWriter::new(&mut output);
        serde_json::to_writer(&mut writer, manifest).map_err(|error| {
            if error.is_io() {
                io_error("write snapshot manifest", error.into())
            } else {
                rejected("snapshot metadata cannot be encoded")
            }
        })?;
        writer
            .flush()
            .map_err(|e| io_error("flush snapshot manifest", e))?;
    }
    file.sync_all()
        .map_err(|e| io_error("persist snapshot manifest", e))?;
    output.digest()
}

fn read_manifest(
    directory: &Path,
    expected: Option<[u8; 32]>,
) -> Result<(PathBuf, Manifest, [u8; 32])> {
    let root = private_root(directory)?;
    match fs::symlink_metadata(root.join(INCOMPLETE)) {
        Ok(_) => return Err(rejected("snapshot is incomplete")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_error("inspect snapshot completion", e)),
    }
    let mut file = native::open_private(&root.join(MANIFEST), true)
        .map_err(|e| io_error("open snapshot manifest", e))?;
    // Verify the pin before parsing and hash the parsed stream independently
    // on the same handle so a change between passes cannot enter restoration.
    if let Some(pin) = expected {
        let mut input = ManifestStream::new(&mut file);
        io::copy(&mut input, &mut io::sink()).map_err(|e| io_error("read snapshot manifest", e))?;
        if input.digest()? != pin {
            return Err(rejected("snapshot manifest SHA-256 differs"));
        }
        file.rewind()
            .map_err(|e| io_error("rewind snapshot manifest", e))?;
    }
    let mut input = ManifestStream::new(file);
    let decoded = serde_json::from_reader(BufReader::new(&mut input));
    let manifest = decoded.map_err(|error| {
        if error.is_io() {
            io_error("read snapshot manifest", error.into())
        } else {
            rejected("snapshot manifest is malformed")
        }
    })?;
    let sha = input.digest()?;
    if expected.is_some_and(|pin| pin != sha) {
        return Err(rejected("snapshot manifest SHA-256 differs"));
    }
    validate(&manifest)?;
    Ok((root, manifest, sha))
}
fn identity(root: &Path) -> Result<DeviceId> {
    let mut bytes = Vec::new();
    native::open_snapshot_input(&root.join(".verysync-sidecar-identity"))
        .map_err(|e| io_error("open snapshot identity", e))?
        .take(257)
        .read_to_end(&mut bytes)
        .map_err(|e| io_error("read snapshot identity", e))?;
    if bytes.len() > 256 {
        return Err(rejected("snapshot identity exceeds its bound"));
    }
    let text =
        std::str::from_utf8(&bytes).map_err(|_| rejected("snapshot identity is malformed"))?;
    DeviceId::parse(text.trim()).map_err(|_| rejected("snapshot identity is malformed"))
}
fn source_path(root: &Path, path: &Path) -> Result<PathBuf> {
    relative(path)?;
    let mut current = root.to_owned();
    let count = path.components().count();
    for (index, part) in path.components().enumerate() {
        current.push(part);
        let meta =
            fs::symlink_metadata(&current).map_err(|e| io_error("inspect snapshot entry", e))?;
        if linked(&meta) || (index + 1 < count && !meta.is_dir()) {
            return Err(rejected("snapshot contains a linked or invalid ancestor"));
        }
    }
    Ok(current)
}
fn copy_file(
    source: &Path,
    destination: &Path,
    entry: &Entry,
    control: &Control,
    expected: bool,
) -> Result<[u8; 32]> {
    control.check()?;
    let mut input =
        native::open_snapshot_input(source).map_err(|e| io_error("open offline state file", e))?;
    let before = input
        .metadata()
        .map_err(|e| io_error("inspect offline state file", e))?;
    let modified = before
        .modified()
        .map_err(|e| io_error("inspect source modification time", e))?;
    if before.len() != entry.bytes || (!expected && entry.modified != Some(modified)) {
        return Err(rejected("state file size changed"));
    }
    let mut output =
        native::create_private(destination).map_err(|e| io_error("create copied state file", e))?;
    let mut buffer = [0; 64 * 1024];
    let mut count = 0u64;
    let mut sha = Sha256::new();
    loop {
        control.check()?;
        let n = input
            .read(&mut buffer)
            .map_err(|e| io_error("read offline state file", e))?;
        if n == 0 {
            break;
        }
        count = count
            .checked_add(n as u64)
            .ok_or(rejected("state file size overflows"))?;
        if count > entry.bytes {
            return Err(rejected("state file grew while copying"));
        }
        output
            .write_all(&buffer[..n])
            .map_err(|e| io_error("copy offline state file", e))?;
        sha.update(&buffer[..n]);
    }
    let after = input
        .metadata()
        .map_err(|e| io_error("recheck offline state file", e))?;
    if count != entry.bytes
        || before.len() != after.len()
        || modified
            != after
                .modified()
                .map_err(|e| io_error("recheck source modification time", e))?
    {
        return Err(rejected("state file changed while copying"));
    }
    let sha: [u8; 32] = sha.finalize().into();
    if expected && sha != entry.sha256 {
        return Err(rejected("state file SHA-256 differs"));
    }
    if let Some(modified) = entry.modified {
        output
            .set_times(fs::FileTimes::new().set_modified(modified))
            .map_err(|e| io_error("retain state file time", e))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        output
            .set_permissions(fs::Permissions::from_mode(if entry.executable {
                0o700
            } else {
                0o600
            }))
            .map_err(|e| io_error("retain private owner executable bit", e))?;
    }
    output
        .sync_all()
        .map_err(|e| io_error("persist copied state file", e))?;
    Ok(sha)
}

fn capture(
    source: &Path,
    device: DeviceId,
    program: ProgramInfo,
    generation: state::Generation,
    options: StateBackupOptions,
    control: &Control,
) -> Result<StateBackup> {
    control.check()?;
    let source = state::existing(source)?;
    let lease = state::StateLease::acquire(&source)?;
    lease
        .require_stopped_generation(generation, program.sha256, true)
        .map_err(|_| rejected("state no longer matches this normally stopped owner and program"))?;
    if identity(&source)? != device {
        return Err(rejected("source state identity differs"));
    }
    let root = new_root(&options.destination, &source)?;
    let _copy_lease = retention::register(&root, retention::CopyRole::Snapshot)?;
    write_private(&root.join(INCOMPLETE), b"incomplete private snapshot\n")?;
    let data = root.join("data");
    native::create_directory(&data)
        .map_err(|e| io_error("create snapshot content directory", e))?;
    let mut manifest = Manifest {
        format: 1,
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        device,
        program_version: program.version,
        program_sha256: program.sha256,
        total_bytes: 0,
        entries: Vec::new(),
    };
    let mut budget = TraversalBudget::new(options.max_entries);
    collect(
        &source,
        &data,
        Path::new(""),
        &options,
        &mut manifest,
        &mut budget,
        control,
    )?;
    validate(&manifest)?;
    control.check()?;
    let sha = write_manifest(&root, &manifest)?;
    control.check()?;
    fs::remove_file(root.join(INCOMPLETE)).map_err(|e| io_error("complete private snapshot", e))?;
    Ok(StateBackup {
        directory: root,
        info: manifest.info(sha),
    })
}

// Charge names before queuing them, including siblings still waiting in
// ancestor frames. The entry allowance covers both queued and visited names.
struct TraversalBudget {
    remaining: usize,
    pending_bytes: usize,
    encoded_size: usize,
}

impl TraversalBudget {
    fn new(remaining: usize) -> Self {
        Self {
            remaining,
            pending_bytes: 0,
            encoded_size: 0,
        }
    }

    fn enqueue(&mut self, name: &std::ffi::OsStr) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(rejected("state snapshot entry bound exceeded"))?;
        self.pending_bytes = self
            .pending_bytes
            .checked_add(name.as_encoded_bytes().len())
            .filter(|bytes| *bytes <= MAX_BACKUP_PENDING_NAME_BYTES)
            .ok_or(rejected("pending state-copy names exceed their byte bound"))?;
        Ok(())
    }

    fn dequeue(&mut self, name: &std::ffi::OsStr) {
        self.pending_bytes -= name.as_encoded_bytes().len();
    }
}

fn collect(
    source: &Path,
    destination: &Path,
    path: &Path,
    options: &StateBackupOptions,
    manifest: &mut Manifest,
    budget: &mut TraversalBudget,
    control: &Control,
) -> Result<()> {
    control.check()?;
    let mut children = Vec::new();
    for item in
        fs::read_dir(source.join(path)).map_err(|e| io_error("enumerate offline state", e))?
    {
        control.check()?;
        let item = item.map_err(|e| io_error("read offline state entry", e))?;
        let name = item.file_name();
        if path.as_os_str().is_empty()
            && [
                state::LEASE,
                state::GENERATION,
                "verysync.lock",
                "gui.sock",
                "tmp",
            ]
            .iter()
            .any(|excluded| name == *excluded)
        {
            continue;
        }
        budget.enqueue(&name)?;
        children.push(name);
    }
    children.sort_unstable();
    for name in children {
        control.check()?;
        budget.dequeue(&name);
        let path = path.join(name);
        relative(&path)?;
        let meta = fs::symlink_metadata(source.join(&path))
            .map_err(|e| io_error("inspect offline state entry", e))?;
        if linked(&meta) || (!meta.is_dir() && !meta.is_file()) {
            return Err(rejected("state contains a linked or special entry"));
        }
        let mut entry = Entry {
            path: path.clone(),
            directory: meta.is_dir(),
            bytes: 0,
            sha256: [0; 32],
            modified: None,
            executable: false,
        };
        if meta.is_file() {
            entry.bytes = meta.len();
            entry.modified = Some(
                meta.modified()
                    .map_err(|e| io_error("read state file time", e))?,
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                entry.executable = meta.permissions().mode() & 0o100 != 0;
            }
            manifest.total_bytes = manifest
                .total_bytes
                .checked_add(entry.bytes)
                .filter(|n| *n <= options.max_bytes)
                .ok_or(rejected("state snapshot byte bound exceeded"))?;
        }
        let cost = serde_json::to_vec(&entry)
            .map_err(|_| rejected("snapshot entry cannot be encoded"))?
            .len()
            + 128;
        budget.encoded_size = budget
            .encoded_size
            .checked_add(cost)
            .ok_or(rejected("snapshot metadata size overflows"))?;
        if budget.encoded_size as u64 > MAX_MANIFEST - 1024 * 1024 {
            return Err(rejected("snapshot manifest exceeds its bound"));
        }
        if entry.directory {
            native::create_directory(&destination.join(&path))
                .map_err(|e| io_error("create snapshot subdirectory", e))?;
            manifest.entries.push(entry);
            collect(
                source,
                destination,
                &path,
                options,
                manifest,
                budget,
                control,
            )?;
        } else {
            entry.sha256 = copy_file(
                &source.join(&path),
                &destination.join(&path),
                &entry,
                control,
                false,
            )?;
            manifest.entries.push(entry);
        }
    }
    Ok(())
}

fn restore(
    source: &Path,
    expected: [u8; 32],
    destination: &Path,
    control: &Control,
) -> Result<PathBuf> {
    control.check()?;
    let _source_lease = retention::borrow_snapshot(source)?;
    let (source, manifest, _) = read_manifest(source, Some(expected))?;
    restore_manifest(&source, &manifest, destination, control)
}

fn restore_manifest(
    source: &Path,
    manifest: &Manifest,
    destination: &Path,
    control: &Control,
) -> Result<PathBuf> {
    control.check()?;
    let content = private_root(&source.join("data"))?;
    let destination = new_root(destination, source)?;
    let lease = retention::register(&destination, retention::CopyRole::Restore)?;
    write_private(
        &destination.join(state::RESTORE_INCOMPLETE),
        b"incomplete private restore\n",
    )?;
    let mut entries: Vec<_> = manifest.entries.iter().collect();
    entries.sort_by(|a, b| {
        a.path
            .components()
            .count()
            .cmp(&b.path.components().count())
            .then(a.path.cmp(&b.path))
    });
    for entry in entries.iter().filter(|e| e.directory) {
        control.check()?;
        let path = source_path(&content, &entry.path)?;
        if !fs::symlink_metadata(path)
            .map_err(|e| io_error("inspect snapshot directory", e))?
            .is_dir()
        {
            return Err(rejected("snapshot directory type differs"));
        }
        native::create_directory(&destination.join(&entry.path))
            .map_err(|e| io_error("create restored subdirectory", e))?;
    }
    for entry in entries
        .iter()
        .filter(|e| !e.directory && e.path != Path::new(state::MARKER))
    {
        control.check()?;
        let path = source_path(&content, &entry.path)?;
        copy_file(&path, &destination.join(&entry.path), entry, control, true)?;
    }
    if identity(&destination)? != manifest.device {
        return Err(rejected("restored identity differs from the snapshot"));
    }
    let marker_path = source_path(&content, Path::new(state::MARKER))?;
    let mut marker = Vec::new();
    native::open_snapshot_input(&marker_path)
        .map_err(|e| io_error("open snapshot admission marker", e))?
        .take(129)
        .read_to_end(&mut marker)
        .map_err(|e| io_error("read snapshot admission marker", e))?;
    if marker != state::FORMAT {
        return Err(rejected("snapshot admission marker content differs"));
    }
    complete_restore(&destination, control)?;
    drop(lease);
    Ok(destination)
}

fn complete_restore(destination: &Path, control: &Control) -> Result<()> {
    control.check()?;
    write_private(&destination.join(state::MARKER), state::FORMAT)?;
    fs::remove_file(destination.join(state::RESTORE_INCOMPLETE))
        .map_err(|e| io_error("complete restored state admission", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queued_names_share_the_limit_across_recursion_frames() -> Result<()> {
        let mut budget = TraversalBudget::new(MAX_ENTRIES);
        let text = "a".repeat(256);
        let name = std::ffi::OsStr::new(&text);
        for _ in 0..65536 {
            budget.enqueue(name)?;
        }
        assert_eq!(budget.pending_bytes, 16 * 1024 * 1024);
        assert!(matches!(
            budget.enqueue(std::ffi::OsStr::new("x")),
            Err(Error::InvalidArtifact { .. })
        ));
        budget.dequeue(name);
        budget.enqueue(name)?;
        Ok(())
    }

    #[tokio::test]
    async fn pooled_worker_rejects_expired_deadline_before_work() {
        let started = Arc::new(AtomicBool::new(false));
        let flag = started.clone();
        let outcome = worker(
            &const { crate::ErrorLocation::new("ManagedInstance::backup_state", None) },
            Duration::from_nanos(1),
            move |_| {
                flag.store(true, Ordering::Release);
                Ok(())
            },
        )
        .await;
        assert!(matches!(outcome, Err(Error::Timeout { .. })));
        assert!(!started.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn queued_copy_expires_without_writing() -> Result<()> {
        // Saturate a separate process so parallel tests can still use their pool.
        const CHILD: &str = "VERYSYNC_TEST_QUEUED_COPY_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", std::thread::current().name().unwrap()])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        } else {
            let temporary = tempfile::tempdir().unwrap();
            let marker = temporary.path().join("unexpected");
            let target = marker.clone();
            let timeout = Duration::from_secs(5);
            let (entered, mut started) = tokio::sync::mpsc::channel(16);
            let mut tasks = Vec::new();
            let mut releases = Vec::new();
            for _ in 0..16 {
                let signal = entered.clone();
                let (release, wait) = std::sync::mpsc::channel();
                releases.push(release);
                tasks.push(tokio::spawn(worker(
                    &const { crate::ErrorLocation::new("ManagedInstance::backup_state", None) },
                    timeout,
                    move |_| {
                        signal.blocking_send(()).unwrap();
                        wait.recv_timeout(timeout).unwrap();
                        Ok(())
                    },
                )));
            }
            drop(entered);
            for _ in 0..16 {
                assert_eq!(started.recv().await, Some(()));
            }
            let result = worker(
                &const { crate::ErrorLocation::new("ManagedInstance::backup_state", None) },
                Duration::from_millis(20),
                move |_| write_private(&target, b"unexpected"),
            )
            .await;
            for release in releases {
                release.send(()).unwrap();
            }
            for task in tasks {
                task.await.unwrap()?;
            }
            assert!(matches!(result, Err(Error::Timeout { .. })));
            assert!(!marker.exists());
        }
        Ok(())
    }

    #[tokio::test]
    async fn dropping_worker_cancels_final_restore_admission() -> Result<()> {
        let temporary = tempfile::tempdir().unwrap();
        let destination = temporary.path().join("restore");
        native::create_directory(&destination).unwrap();
        write_private(&destination.join(state::RESTORE_INCOMPLETE), b"incomplete")?;
        let target = destination.clone();
        let (ready, entered) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let (finished, outcome) = tokio::sync::oneshot::channel();
        let timeout = Duration::from_secs(5);
        let task = tokio::spawn(worker(
            &const { crate::ErrorLocation::new("ManagedInstance::backup_state", None) },
            timeout,
            move |control| {
                ready.send(()).unwrap();
                wait.recv_timeout(timeout).unwrap();
                finished.send(complete_restore(&target, control)).unwrap();
                Ok(())
            },
        ));
        entered.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        assert!(matches!(
            outcome.await.unwrap(),
            Err(Error::InvalidArtifact {
                reason: "state copy was cancelled",
                ..
            })
        ));
        assert!(destination.join(state::RESTORE_INCOMPLETE).exists());
        assert!(!destination.join(state::MARKER).exists());
        Ok(())
    }

    #[test]
    fn pinned_malformed_manifest_reports_parse_error_before_partial_digest() -> Result<()> {
        let (_temp, root, _) = fixture();
        let bytes = vec![b'!'; 65536];
        write_private(&root.join(MANIFEST), &bytes)?;
        let pin = Sha256::digest(&bytes).into();
        assert!(matches!(
            read_manifest(&root, Some(pin)),
            Err(Error::InvalidArtifact {
                reason: "snapshot manifest is malformed",
                ..
            })
        ));
        assert!(matches!(
            read_manifest(&root, Some([0; 32])),
            Err(Error::InvalidArtifact {
                reason: "snapshot manifest SHA-256 differs",
                source: None,
                kind: crate::ArtifactKind::Backup,
                ..
            })
        ));
        Ok(())
    }

    #[tokio::test]
    async fn streamed_manifest_matches_wire_bytes_and_pinned_restore() -> Result<()> {
        let (temp, root, manifest) = fixture();
        let digest = write_manifest(&root, &manifest)?;
        let encoded = serde_json::to_vec(&manifest).unwrap();
        assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&encoded)));
        let timeout = Duration::from_secs(5);
        let backup = StateBackup::open(
            crate::LocalAbsolutePath::parse(&root)?,
            digest,
            crate::NonZeroTimeout::new(timeout)?,
        )
        .await?;
        let verified = backup
            .verify_recovery(
                crate::LocalAbsolutePath::parse(temp.path().join("verified"))?,
                crate::NonZeroTimeout::new(timeout)?,
            )
            .await?;
        assert_eq!(verified.verified_files(), (6, manifest.total_bytes));
        fs::OpenOptions::new()
            .write(true)
            .open(root.join(MANIFEST))
            .unwrap()
            .set_len(MAX_MANIFEST + 1)
            .unwrap();
        assert!(matches!(
            StateBackup::open(
                crate::LocalAbsolutePath::parse(&root)?,
                digest,
                crate::NonZeroTimeout::new(timeout)?
            )
            .await,
            Err(Error::InvalidArtifact { .. })
        ));
        Ok(())
    }

    fn fixture() -> (tempfile::TempDir, PathBuf, Manifest) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("snapshot");
        native::create_directory(&root).unwrap();
        native::create_directory(&root.join("data")).unwrap();
        let device =
            DeviceId::parse("AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA")
                .unwrap();
        let mut entries = Vec::new();
        let mut total = 0;
        for (name, data) in [
            (state::MARKER, state::FORMAT),
            (".verysync-sidecar-identity", device.as_str().as_bytes()),
            (".verysync-sidecar-configured", b"1".as_slice()),
            ("key.pem", b"synthetic key".as_slice()),
            ("cert.pem", b"synthetic certificate".as_slice()),
            ("setting.dat", b"synthetic configuration".as_slice()),
        ] {
            write_private(&root.join("data").join(name), data).unwrap();
            total += data.len() as u64;
            entries.push(Entry {
                path: name.into(),
                directory: false,
                bytes: data.len() as u64,
                sha256: Sha256::digest(data).into(),
                modified: Some(SystemTime::UNIX_EPOCH),
                executable: false,
            });
        }
        (
            temp,
            root,
            Manifest {
                format: 1,
                os: std::env::consts::OS.into(),
                arch: std::env::consts::ARCH.into(),
                device,
                program_version: crate::BASELINE_ENGINE_VERSION.into(),
                program_sha256: [7; 32],
                total_bytes: total,
                entries,
            },
        )
    }
    #[test]
    fn snapshot_debug_omits_manifest_and_program_digests() {
        let (_temp, directory, mut manifest) = fixture();
        manifest.program_sha256 = [171; 32];
        let backup = StateBackup {
            directory,
            info: manifest.info([171; 32]),
        };
        crate::managed::assert_digest_redacted(backup.info());
        crate::managed::assert_digest_redacted(&backup);
    }

    fn commit(root: &Path, manifest: &Manifest) -> [u8; 32] {
        let bytes = serde_json::to_vec(manifest).unwrap();
        // Only this test-owned manifest is rewritten to synthesize hostile input.
        if root.join(MANIFEST).exists() {
            fs::write(root.join(MANIFEST), &bytes).unwrap();
        } else {
            write_private(&root.join(MANIFEST), &bytes).unwrap();
        }
        Sha256::digest(bytes).into()
    }

    #[tokio::test]
    async fn pinned_hostile_manifest_paths_do_not_escape_or_create_state() {
        let paths = vec![
            "../escape-created",
            "/absolute-outside",
            "inside/../../escape-created",
            ".",
            "inside//child",
        ];
        #[cfg(windows)]
        let paths = {
            let mut p = paths;
            p.extend([
                "C:\\outside",
                "\\\\server\\share",
                "CON",
                "file:stream",
                "trailing.",
            ]);
            p
        };
        for path in paths {
            let (temp, root, mut manifest) = fixture();
            let sha = commit(&root, &manifest);
            StateBackup::open(
                crate::LocalAbsolutePath::parse(&root).unwrap(),
                sha,
                crate::NonZeroTimeout::from_secs(5).unwrap(),
            )
            .await
            .unwrap();
            fs::write(temp.path().join("outside-sentinel"), b"retain outside data").unwrap();
            manifest.entries.push(Entry {
                path: path.into(),
                directory: false,
                bytes: 0,
                sha256: Sha256::digest([]).into(),
                modified: Some(SystemTime::UNIX_EPOCH),
                executable: false,
            });
            let sha = commit(&root, &manifest);
            assert!(matches!(
                StateBackup::open(
                    crate::LocalAbsolutePath::parse(&root).unwrap(),
                    sha,
                    crate::NonZeroTimeout::from_secs(5).unwrap()
                )
                .await,
                Err(Error::InvalidArtifact { .. })
            ));
            assert_eq!(
                fs::read(temp.path().join("outside-sentinel")).unwrap(),
                b"retain outside data"
            );
            assert!(!temp.path().join("escape-created").exists());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn linked_snapshot_ancestor_is_not_followed_and_partial_state_is_not_admitted() {
        let (temp, root, mut manifest) = fixture();
        let outside = temp.path().join("outside");
        native::create_directory(&outside).unwrap();
        let bytes = b"private synthetic outside bytes";
        write_private(&outside.join("secret"), bytes).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("data").join("linked")).unwrap();
        manifest.entries.push(Entry {
            path: "linked".into(),
            directory: true,
            bytes: 0,
            sha256: [0; 32],
            modified: None,
            executable: false,
        });
        manifest.entries.push(Entry {
            path: Path::new("linked").join("secret"),
            directory: false,
            bytes: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
            modified: Some(SystemTime::UNIX_EPOCH),
            executable: false,
        });
        manifest.total_bytes += bytes.len() as u64;
        let sha = commit(&root, &manifest);
        let backup = StateBackup::open(
            crate::LocalAbsolutePath::parse(&root).unwrap(),
            sha,
            crate::NonZeroTimeout::from_secs(5).unwrap(),
        )
        .await
        .unwrap();
        let output = temp.path().join("restore");
        assert!(backup
            .restore_to(
                crate::LocalAbsolutePath::parse(&output).unwrap(),
                crate::NonZeroTimeout::from_secs(5).unwrap()
            )
            .await
            .is_err());
        assert!(!output.join("linked").join("secret").exists());
        assert!(!output.join(state::MARKER).exists());
        assert!(output.join(state::RESTORE_INCOMPLETE).is_file());
        assert_eq!(fs::read(outside.join("secret")).unwrap(), bytes);
    }
}

#[cfg(test)]
#[test]
fn invalid_copy_counts_are_input_errors_before_io() -> Result<()> {
    let root = tempfile::tempdir().unwrap();
    let path = crate::LocalAbsolutePath::new(root.path().join("missing"))?;
    let check = |error: Error, entry: &str, parameter: &str| {
        assert!(matches!(
            error,
            Error::InvalidInput {
                issue: crate::InputIssue::OutOfRange,
                ..
            }
        ));
        assert_eq!(error.stage(), crate::ErrorStage::Validate);
        assert_eq!(error.location().entry(), entry);
        assert_eq!(error.location().parameter(), Some(parameter));
    };
    for count in [0, MAX_ENTRIES + 1] {
        check(
            StateBackupOptions::new(path.clone())?
                .max_entries(count)
                .unwrap_err(),
            "StateBackupOptions::max_entries",
            "entries",
        );
    }
    for count in [0, 1025] {
        check(
            crate::managed::InventoryLimit::new(count).unwrap_err(),
            "InventoryLimit::new",
            "limit",
        );
    }
    assert!(!path.as_path().exists());
    Ok(())
}
