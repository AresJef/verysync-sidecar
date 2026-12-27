//! Immutable program generations with a cross-process preparation lock and atomic index.

use super::transfer_staging::InventoryLimit;
use super::{native, PROGRAM_CACHE_MARKER};
use crate::internal::worker_pool::{self, Admission, WorkerError};
use crate::internal::{fs_safe, hex_digest::encode_lower as hex};
use crate::operation_options::remaining_until;
use crate::{DownloadOptions, Error, LocalProgram, OfficialProgram, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Read,
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

pub(crate) mod inventory;
pub use inventory::{
    CacheGeneration, CacheGenerationRole, CacheInventory, CacheProgramReference, CachePruneOptions,
    CachePruneReport,
};

const RESOLVE: &str = "resolve fixed program cache";
const GENERATION_RECORD: &str = "generation.json";
const MAX_PROGRAM: u64 = 256 * 1024 * 1024;

/// Whether a cache miss may explicitly fetch the selected fixed official asset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CachePolicy {
    /// Read and verify existing entries only; never download or initialize a cache.
    Offline,
    /// Fetch only the exact selected asset when missing or corrupt.
    DownloadMissing,
}
/// How the exact program was obtained by this resolve call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheStatus {
    /// Existing bytes were rehashed and matched a complete fixed index.
    VerifiedHit,
    /// This call downloaded and committed a new immutable program generation.
    Downloaded,
}
/// A verified program at an immutable cache path. Cache resolution never runs it.
#[derive(Clone, Debug)]
pub struct CachedProgram {
    program: LocalProgram,
    asset: OfficialProgram,
    status: CacheStatus,
}
impl CachedProgram {
    /// Local program with its actual executable digest pinned for managed startup.
    pub fn program(&self) -> &LocalProgram {
        &self.program
    }
    /// Exact fixed official archive identity.
    pub fn asset(&self) -> &OfficialProgram {
        &self.asset
    }
    /// Actual hit/download outcome for this call.
    pub fn status(&self) -> CacheStatus {
        self.status
    }
}

/// Optional positive byte and count limits for cache admission.
#[derive(Clone, Copy, Default, Debug)]
pub struct CacheQuota {
    max_total_bytes: Option<u64>,
    max_generations: Option<usize>,
}
impl CacheQuota {
    /// Leave either limit unset to disable that constraint.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if a supplied byte or generation limit is zero.
    pub fn new(max_total_bytes: Option<u64>, max_generations: Option<usize>) -> Result<Self> {
        if max_total_bytes == Some(0) || max_generations == Some(0) {
            let context = if max_total_bytes == Some(0) {
                crate::error::context!("CacheQuota::new", Validate, Some("max_total_bytes"))
            } else {
                crate::error::context!("CacheQuota::new", Validate, Some("max_generations"))
            };
            return Err(crate::Error::InvalidInput {
                reason: "cache quotas must be positive",
                issue: crate::InputIssue::OutOfRange,
                context,
            });
        }
        Ok(Self {
            max_total_bytes,
            max_generations,
        })
    }
    /// Whether at least one limit is active.
    pub fn enabled(self) -> bool {
        self.max_total_bytes.is_some() || self.max_generations.is_some()
    }
}

/// Opt-in cleanup policy for cache admission.
#[derive(Clone, Copy, Default, Debug)]
#[non_exhaustive]
pub enum CacheAutoCleanup {
    /// Keep existing entries.
    #[default]
    Disabled,
    /// Reclaim only eligible entries under the conservative policy.
    Conservative,
}

/// Explicit cache root. Construction performs no filesystem, network or engine I/O.
/// Existing nonempty unmarked caller directories are never adopted. Old immutable generations
/// are retained, including programs used by a persistent core after its caller exits.
#[derive(Clone)]
pub struct ProgramCache {
    root: PathBuf,
    source: Option<crate::releases::DownloadSourceUrl>,
    fallbacks: Vec<crate::releases::DownloadSourceUrl>,
    timeout: Duration,
    quota: CacheQuota,
    cleanup: CacheAutoCleanup,
}
impl std::fmt::Debug for ProgramCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProgramCache")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}
impl ProgramCache {
    /// Set the cache admission quota.
    pub fn quota(mut self, quota: CacheQuota) -> Self {
        self.quota = quota;
        self
    }
    /// Select the opt-in cleanup policy.
    pub fn auto_cleanup(mut self, cleanup: CacheAutoCleanup) -> Self {
        self.cleanup = cleanup;
        self
    }

    /// Select verified fallback mirrors for permitted cache misses.
    ///
    /// # Errors
    ///
    /// Returns `LimitExceeded` for more than 16 fallback sources.
    pub fn fallback_sources(
        mut self,
        sources: impl IntoIterator<Item = crate::releases::DownloadSourceUrl>,
    ) -> Result<Self> {
        self.fallbacks = super::download::fallback_sources(
            sources,
            crate::error::context!("ProgramCache::fallback_sources", Validate, Some("sources")),
        )?;
        Ok(self)
    }

    /// Select a new, empty private, or already library-marked absolute root.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the cache root lacks a directory name or contains a forbidden
    /// component.
    pub fn new(root: crate::LocalAbsolutePath) -> Result<Self> {
        #[cfg(unix)]
        let root = native::directory_leaf(root.as_path()).to_owned();
        #[cfg(windows)]
        let root = root.into_path_buf();
        if !root.is_absolute()
            || root.file_name().is_none()
            || root
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
            || root.as_os_str().as_encoded_bytes().contains(&0)
        {
            return Err(Error::InvalidInput {
                reason:
                    "cache root must be an absolute native directory without dot components or NUL",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("ProgramCache::new", Validate, Some("root")),
            });
        }
        Ok(Self {
            root,
            source: None,
            fallbacks: Vec::new(),
            timeout: Duration::from_secs(300),
            quota: CacheQuota::default(),
            cleanup: CacheAutoCleanup::default(),
        })
    }
    /// Bound lock waiting, validation, optional transfer and index commit together.
    pub fn timeout(mut self, timeout: crate::NonZeroTimeout) -> Self {
        self.timeout = timeout.as_duration();
        self
    }
    /// Explicit mirror for the selected asset, retaining its fixed archive SHA/size.
    /// Uses the same HTTPS/literal-loopback and credential restrictions as preparation.
    pub fn source_url(mut self, source: crate::releases::DownloadSourceUrl) -> Self {
        self.source = Some(source);
        self
    }
    /// Resolve and rehash an exact fixed asset; no latest-version fallback or engine execution.
    /// Cancelling this future requests cleanup; a commit racing cancellation can leave
    /// a complete verified cache entry, which a later offline resolve can reconcile.
    ///
    /// # Errors
    ///
    /// Returns `CacheMiss` when offline and no matching entry exists. Verification, quota and
    /// filesystem failures also prevent resolution.
    pub async fn resolve(
        &self,
        asset: OfficialProgram,
        policy: CachePolicy,
    ) -> Result<CachedProgram> {
        const ENTRY: crate::ErrorLocation =
            crate::ErrorLocation::new("ProgramCache::resolve", None);
        crate::error::request_scope(&ENTRY, async move {
            crate::error::require_runtime(crate::error::context!(
                "ProgramCache::resolve",
                Preflight
            ))?;
            let deadline = Instant::now()
                .checked_add(self.timeout)
                .ok_or_else(|| rejected("invalid cache deadline"))?;
            let cancelled = Arc::new(AtomicBool::new(false));
            let _cancel = Cancel(cancelled.clone());
            let cache = self.clone();
            tokio::time::timeout(self.timeout, async move {
                let lookup_asset = asset.clone();
                let lookup_cancel = cancelled.clone();
                let lookup = worker_pool::admit(deadline.into(), move || {
                    let attempt = super::blocking_work(&ENTRY, || {
                        lookup(
                            &cache,
                            &lookup_asset,
                            policy,
                            lookup_cancel.clone(),
                            deadline,
                        )
                    });
                    Ok(match attempt() {
                        Ok(Lookup::Busy) => Admission::BusyLock,
                        result => Admission::Acquired(result),
                    })
                })
                .await
                .map_err(worker_error)?
                .map_err(|e| io("admit cache lookup", e))??;
                let lease = match lookup {
                    Lookup::Busy => return Err(rejected("cache admission was interrupted")),
                    Lookup::Hit(program) => return Ok(*program),
                    Lookup::Prepare(lease) => lease,
                };
                check(&cancelled, deadline)?;
                let generation = format!("generation-{}", random_id()?);
                let destination = lease.directory.join(format!("preparing-{}", random_id()?));
                let mut options = DownloadOptions::new(
                    asset.clone(),
                    crate::LocalAbsolutePath::new(destination)?,
                )?
                .fallback_sources(self.fallbacks.clone())?
                .cache_lease(lease.clone());
                if let Some(source) = &self.source {
                    options = options.source_url(source.clone());
                }
                let remaining = remaining_until(deadline.into(), RESOLVE)?;
                let prepared = options
                    .timeout(crate::NonZeroTimeout::new(remaining)?)
                    .prepare_at(&ENTRY)
                    .await?;
                owner(&ENTRY, deadline, move || {
                    commit(lease, generation, prepared, &cancelled, deadline)
                })
                .await
            })
            .await
            .map_err(|_| Error::Timeout {
                operation: RESOLVE,
                source: None,
                context: crate::error::context!("ProgramCache::resolve", Receive),
            })?
        })
        .await
    }
}

struct Cancel(Arc<AtomicBool>);
impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

pub(super) struct CacheLease {
    _lock: fs_safe::LockedFile,
    _root_lock: Option<fs_safe::LockedFile>,
    quota: CacheQuota,
    directory: PathBuf,
    index: PathBuf,
    _root_handle: File,
    _directory_handle: File,
}
enum Lookup {
    Busy,
    Hit(Box<CachedProgram>),
    Prepare(Arc<CacheLease>),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    schema: u32,
    #[serde(flatten)]
    selection: Selection,
    generation: String,
    executable_bytes: u64,
    executable_sha256: [u8; 32],
}
#[derive(Serialize, Deserialize, PartialEq)]
struct Selection {
    version: String,
    target: String,
    archive_sha256: [u8; 32],
    archive_bytes: Option<u64>,
    archive_filename: Option<String>,
    archive_format: Option<String>,
    executable_name: Option<String>,
}
impl Selection {
    fn new(asset: &OfficialProgram) -> Self {
        Self {
            version: asset.version().as_str().into(),
            target: asset.target().id(),
            archive_sha256: asset.archive_sha256(),
            archive_bytes: Some(asset.archive_bytes()),
            archive_filename: Some(asset.archive_filename().into()),
            archive_format: Some(
                match asset.archive_format() {
                    crate::ArchiveFormat::Zip => "zip",
                    crate::ArchiveFormat::TarGz => "tar.gz",
                }
                .into(),
            ),
            executable_name: Some(asset.executable_name().into()),
        }
    }

    fn legacy(asset: &OfficialProgram) -> Self {
        Self {
            archive_bytes: None,
            archive_filename: None,
            archive_format: None,
            executable_name: None,
            ..Self::new(asset)
        }
    }

    fn key(&self, schema: u32) -> Option<String> {
        if schema == 1
            && self.archive_bytes.is_none()
            && self.archive_filename.is_none()
            && self.archive_format.is_none()
            && self.executable_name.is_none()
        {
            return Some(hex(&self.archive_sha256));
        }
        if schema != 2 {
            return None;
        }
        let mut hash = Sha256::new();
        hash.update(b"verysync-sidecar-cache-v2\0");
        for field in [
            self.version.as_bytes(),
            self.target.as_bytes(),
            &self.archive_sha256,
            &self.archive_bytes?.to_be_bytes(),
            self.archive_filename.as_ref()?.as_bytes(),
            self.archive_format.as_ref()?.as_bytes(),
            self.executable_name.as_ref()?.as_bytes(),
        ] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field);
        }
        Some(hex(&hash.finalize()))
    }
}

fn lookup(
    cache: &ProgramCache,
    asset: &OfficialProgram,
    policy: CachePolicy,
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<Lookup> {
    check(&cancelled, deadline)?;
    let root = &cache.root;
    let marker = root.join(PROGRAM_CACHE_MARKER);
    let created = match fs::symlink_metadata(root) {
        Ok(metadata) => {
            #[cfg(windows)]
            let linked = {
                use std::os::windows::fs::MetadataExt;
                use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
                metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            };
            #[cfg(unix)]
            let linked = metadata.is_symlink();
            if !metadata.is_dir() || linked {
                return Err(root_safety(crate::SafetyRule::UnsafePath));
            }
            false
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && policy == CachePolicy::Offline => {
            return Err(Error::CacheMiss {
                context: crate::error::context!("ProgramCache::resolve", Preflight),
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match native::create_directory(root) {
                Ok(()) => true,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
                Err(e) => return Err(io("create private cache root", e)),
            }
        }
        Err(e) => return Err(io("inspect cache root", e)),
    };
    let root_handle = native::retain_private_directory(root).map_err(|e| {
        let denied = e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error().is_none();
        let cause = io("verify private cache root", e);
        if denied {
            root_safety(crate::SafetyRule::Permissions).secondary(Some(cause))
        } else {
            cause
        }
    })?;
    if !marker
        .try_exists()
        .map_err(|e| io("inspect cache marker", e))?
    {
        if policy == CachePolicy::Offline {
            return Err(Error::CacheMiss {
                context: crate::error::context!("ProgramCache::resolve", Preflight),
            });
        }
        if !created
            && fs::read_dir(root)
                .map_err(|e| io("inspect unmarked cache admission", e))?
                .next()
                .transpose()
                .map_err(|e| io("inspect cache admission entry", e))?
                .is_some()
            && !marker
                .try_exists()
                .map_err(|e| io("inspect cache marker", e))?
        {
            return Err(rejected("nonempty caller directory is not a library cache"));
        }
        // Either concurrent initializer can atomically create the same marker.
        // This avoids guessing how long the other process needs after mkdir.
        match native::create_directory(&marker) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(io("mark private cache root", e)),
        }
    }
    let directory_handle = native::retain_private_directory(&marker).map_err(|e| {
        access_error(
            e,
            "cache marker must be a private regular directory",
            rejected,
        )
    })?;
    if policy == CachePolicy::DownloadMissing
        && !marker
            .join("root.lock")
            .try_exists()
            .map_err(|e| io("inspect cache root lock", e))?
    {
        inventory::verify_indexes(&marker, &cancelled, deadline)?;
    }
    let controlled =
        cache.quota.enabled() || matches!(cache.cleanup, CacheAutoCleanup::Conservative);
    let root_lock = match lock_slot(&marker.join("root.lock"), policy, !controlled) {
        Ok(Some(lock)) => Some(lock),
        Ok(None) => return Ok(Lookup::Busy),
        Err(Error::CacheMiss { .. }) if policy == CachePolicy::Offline => None,
        Err(error) => return Err(error),
    };
    let key = Selection::new(asset)
        .key(2)
        .ok_or_else(|| rejected("incomplete cache selection"))?;
    let index = marker.join(format!("{key}.json"));
    let lock = marker.join(format!("{key}.lock"));
    if policy == CachePolicy::DownloadMissing
        && !lock
            .try_exists()
            .map_err(|e| io("inspect cache slot lock", e))?
    {
        inventory::verify_indexes(&marker, &cancelled, deadline)?;
    }
    let file = match lock_slot(&lock, policy, false) {
        Ok(Some(file)) => file,
        Ok(None) => return Ok(Lookup::Busy),
        Err(Error::CacheMiss { .. }) => {
            match fs::symlink_metadata(&index) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(io("inspect cache slot", e)),
                Ok(_) => return Err(corrupt("cache slot has no lock")),
            }
            return legacy_hit(&marker, asset, &cancelled, deadline);
        }
        Err(error) => return Err(error),
    };
    let lease = Arc::new(CacheLease {
        _lock: file,
        _root_lock: root_lock,
        quota: cache.quota,
        directory: marker,
        index,
        _root_handle: root_handle,
        _directory_handle: directory_handle,
    });
    let result = match read_index(
        &lease.directory,
        &lease.index,
        asset,
        2,
        &cancelled,
        deadline,
    ) {
        Ok(program) => return Ok(Lookup::Hit(Box::new(program))),
        Err(Error::CacheMiss { .. }) => legacy_hit(&lease.directory, asset, &cancelled, deadline),
        Err(error) => Err(error),
    };
    match result {
        Err(Error::CacheMiss { .. } | Error::InvalidArtifact { .. })
            if policy == CachePolicy::DownloadMissing =>
        {
            inventory::admit(cache, asset, &cancelled, deadline)?;
            Ok(Lookup::Prepare(lease))
        }
        other => other,
    }
}
fn lock_slot(
    lock: &Path,
    policy: CachePolicy,
    shared: bool,
) -> Result<Option<fs_safe::LockedFile>> {
    let file = native::open_private(lock, policy == CachePolicy::Offline).map_err(|e| {
        if policy == CachePolicy::Offline && e.kind() == std::io::ErrorKind::NotFound {
            Error::CacheMiss {
                context: crate::error::context!("ProgramCache::resolve", Preflight),
            }
        } else {
            io("open cache preparation lock", e)
        }
    })?;
    lock_file(file, shared)
}

fn lock_file(file: fs::File, shared: bool) -> Result<Option<fs_safe::LockedFile>> {
    if native::observed_file_stamp(&file)
        .map_err(|e| io("inspect cache lock", e))?
        .links
        != 1
    {
        return Err(rejected("cache lock has extra links"));
    }
    let result = if shared {
        fs_safe::LockedFile::shared(file)
    } else {
        fs_safe::LockedFile::exclusive(file)
    };
    match result {
        Ok(guard) => Ok(Some(guard)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(e)) => Err(io("lock cache preparation", e)),
    }
}

fn legacy_hit(
    directory: &Path,
    asset: &OfficialProgram,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<Lookup> {
    if !asset.bundled
        || crate::official_programs()?
            .iter()
            .filter(|entry| entry.archive_sha256() == asset.archive_sha256())
            .count()
            != 1
    {
        return Err(Error::CacheMiss {
            context: crate::error::context!("ProgramCache::resolve", Preflight),
        });
    }
    let key = hex(&asset.archive_sha256());
    let Some(_lock) = lock_slot(
        &directory.join(format!("{key}.lock")),
        CachePolicy::Offline,
        false,
    )?
    else {
        return Ok(Lookup::Busy);
    };
    let program = read_index(
        directory,
        &directory.join(format!("{key}.json")),
        asset,
        1,
        cancelled,
        deadline,
    )?;
    Ok(Lookup::Hit(Box::new(program)))
}
fn read_index(
    directory: &Path,
    path: &Path,
    asset: &OfficialProgram,
    schema: u32,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<CachedProgram> {
    let file = match native::open_private(path, true) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::CacheMiss {
                context: crate::error::context!("ProgramCache::resolve", Preflight),
            })
        }
        Err(e) => {
            return Err(access_error(
                e,
                "index is not a private regular file",
                corrupt,
            ))
        }
    };
    let mut bytes = Vec::new();
    file.take(16 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io("cannot read index", e))?;
    if bytes.len() > 16 * 1024 {
        return Err(corrupt("index exceeds its size bound"));
    }
    let index: Index = serde_json::from_slice(&bytes)
        .map_err(|source| corruption_with_source("invalid index schema", source))?;
    let expected = if schema == 1 {
        Selection::legacy(asset)
    } else {
        Selection::new(asset)
    };
    if index.schema != schema
        || index.selection != expected
        || asset
            .binary_sha256()
            .is_some_and(|pin| pin != index.executable_sha256)
        || !valid_generation(&index.generation)
        || index.executable_bytes == 0
        || index.executable_bytes > MAX_PROGRAM
    {
        return Err(corrupt("index does not match the exact fixed asset"));
    }
    let directory = directory.join(&index.generation);
    let _directory = native::retain_private_directory(&directory)
        .map_err(|e| generation_error(e, "generation directory is not private and regular"))?;
    let path = directory.join(asset.executable_name());
    let mut file = native::open_private(&path, true)
        .map_err(|e| generation_error(e, "cached executable is not private and regular"))?;
    let metadata = file
        .metadata()
        .map_err(|e| io("cannot inspect cached executable", e))?;
    if metadata.len() != index.executable_bytes {
        return Err(corrupt("cached executable length changed"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 != 0o700 {
            return Err(corrupt("cached executable permission changed"));
        }
    }
    let mut digest = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        check(cancelled, deadline)?;
        let n = file
            .read(&mut buffer)
            .map_err(|e| io("cannot read cached executable", e))?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
    }
    if <[u8; 32]>::from(digest.finalize()) != index.executable_sha256 {
        return Err(corrupt("cached executable SHA-256 changed"));
    }
    Ok(CachedProgram {
        program: LocalProgram::new(crate::LocalAbsolutePath::parse(path)?)
            .expected_sha256(index.executable_sha256),
        asset: asset.clone(),
        status: CacheStatus::VerifiedHit,
    })
}
fn commit(
    lease: Arc<CacheLease>,
    generation: String,
    mut prepared: crate::PreparedProgram,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<CachedProgram> {
    check(cancelled, deadline)?;
    let asset = prepared.asset().clone();
    let bytes = fs::metadata(prepared.program().path())
        .map_err(|e| io("inspect complete cache program", e))?
        .len();
    let index = Index {
        schema: 2,
        selection: Selection::new(&asset),
        generation,
        executable_bytes: bytes,
        executable_sha256: prepared.executable_sha256(),
    };
    let data = serde_json::to_vec(&index).map_err(|source| crate::Error::EncodingFailed {
        source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
        context: crate::error::context!("ProgramCache::resolve", Persist),
    })?;
    // Keep provenance when the current index moves to a later generation.
    // The prepared generation remains disposable if either write fails.
    prepared
        .persist_cache_provenance(GENERATION_RECORD, &data)
        .map_err(|e| io("persist immutable cache provenance", e))?;
    inventory::check_commit(
        &lease,
        prepared
            .program()
            .path()
            .parent()
            .ok_or_else(|| rejected("missing preparation directory"))?,
        bytes,
        data.len() as u64,
        cancelled,
        deadline,
    )?;
    check(cancelled, deadline)?;
    prepared
        .bind_generation(&lease.directory.join(&index.generation))
        .map_err(|e| io("publish cache generation directory", e))?;
    let index_stage = fs_safe::PrivateStage::write(&lease.index, &data)
        .map_err(|e| io("stage complete cache index", e))?;
    check(cancelled, deadline)?;
    let staged = index_stage
        .reopen()
        .and_then(|f| native::observed_file_stamp(&f))
        .map_err(|e| io("identify staged cache index", e))?;
    if let Err(error) = prepared.replace_in_cache_parent(index_stage, &lease.index) {
        // Restoring a Windows pin can fail after successful index replacement.
        // Preserve the generation whenever publication cannot be excluded.
        match fs_safe::open_private(&lease.index).and_then(|f| native::observed_file_stamp(&f)) {
            Ok(current) if current.identity != staged.identity => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => prepared.retain_in_cache(),
        }
        return Err(io("commit complete cache index", error));
    }
    // Retain the generation without an intervening cancellation point.
    prepared.retain_in_cache();
    Ok(CachedProgram {
        program: prepared.program().clone(),
        asset,
        status: CacheStatus::Downloaded,
    })
}
fn valid_generation(name: &str) -> bool {
    name.strip_prefix("generation-")
        .is_some_and(|suffix| suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_hexdigit()))
}
fn random_id() -> Result<String> {
    fs_safe::nonce().map_err(|e| io("create cache identifier", e))
}
fn generation_error(source: std::io::Error, operation: &'static str) -> Error {
    if source.kind() == std::io::ErrorKind::NotFound {
        corruption_with_source(
            "the indexed generation directory or executable is missing",
            source,
        )
    } else {
        access_error(source, operation, corrupt)
    }
}

fn access_error(
    source: std::io::Error,
    reason: &'static str,
    invalid: fn(&'static str) -> Error,
) -> Error {
    if source.raw_os_error().is_some() {
        io(reason, source)
    } else {
        match invalid(reason) {
            Error::InvalidArtifact { .. } => corruption_with_source(reason, source),
            other => other.secondary(Some(io(reason, source))),
        }
    }
}
fn corruption_with_source(
    reason: &'static str,
    source: impl std::error::Error + Send + Sync + 'static,
) -> Error {
    Error::InvalidArtifact {
        reason,
        kind: crate::ArtifactKind::Cache,
        source: Some(crate::OpaqueError::new(
            source,
            crate::ErrorCategory::LocalSystem,
        )),
        context: crate::error::context!("ProgramCache::resolve", Verify),
    }
}
fn root_safety(rule: crate::SafetyRule) -> Error {
    Error::SafetyRejected {
        rule,
        context: crate::error::context!("ProgramCache::resolve", Preflight),
    }
}

fn rejected(reason: &'static str) -> Error {
    Error::PreconditionFailed {
        reason,
        condition: crate::Precondition::CacheState,
        context: crate::error::context!("ProgramCache::resolve", Preflight),
    }
}
fn corrupt(reason: &'static str) -> Error {
    Error::InvalidArtifact {
        reason,
        source: None,
        kind: crate::ArtifactKind::Cache,
        context: crate::error::context!("ProgramCache::resolve", Verify),
    }
}
fn io(operation: &'static str, source: std::io::Error) -> Error {
    Error::local_io(
        operation,
        source,
        crate::error::context!("ProgramCache::resolve", Persist),
    )
}
fn check(cancelled: &AtomicBool, deadline: Instant) -> Result<()> {
    if cancelled.load(Ordering::Acquire) {
        return Err(Error::Cancelled {
            operation: RESOLVE,
            context: crate::error::context!("ProgramCache::resolve", Persist),
        });
    }
    if Instant::now() >= deadline {
        return Err(Error::Timeout {
            operation: RESOLVE,
            source: None,
            context: crate::error::context!("ProgramCache::resolve", Receive),
        });
    }
    Ok(())
}
fn worker_error(error: WorkerError) -> Error {
    match error {
        WorkerError::Timeout => Error::Timeout {
            operation: RESOLVE,
            source: None,
            context: crate::error::context!("ProgramCache::resolve", Receive),
        },
        WorkerError::Spawn(e) => io("start cache file owner", e),
        WorkerError::Closed | WorkerError::WorkerLost => Error::TaskFailed {
            source: None,
            context: crate::error::context!("ProgramCache::resolve", Persist),
        },
    }
}
async fn owner<T: Send + 'static>(
    entry: &'static crate::ErrorLocation,
    deadline: Instant,
    operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    worker_pool::run(deadline.into(), super::blocking_work(entry, operation))
        .await
        .map_err(worker_error)?
}

#[cfg(all(test, windows))]
#[test]
#[ignore = "requires a disposable Windows LocalSystem test context"]
fn windows_system_creates_and_reopens_the_real_cache_lease() -> Result<()> {
    let temp = tempfile::tempdir().map_err(|cause| io("create cache test root", cause))?;
    let root = temp.path().join("controlled-cache");
    let asset = crate::official_programs()?
        .into_iter()
        .find(|entry| {
            entry.target().os() == crate::ProgramOs::Windows
                && entry.target().variant() == crate::BuildVariant::Standard
                && matches!(
                    (std::env::consts::ARCH, entry.target().architecture()),
                    ("x86_64", crate::ProgramArchitecture::Amd64)
                        | ("aarch64", crate::ProgramArchitecture::Arm64)
                )
        })
        .ok_or_else(|| rejected("the native Windows test asset is unavailable"))?;
    for _ in 0..2 {
        let result = lookup(
            &ProgramCache::new(crate::LocalAbsolutePath::parse(&root).unwrap())?,
            &asset,
            CachePolicy::DownloadMissing,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(5),
        )?;
        let Lookup::Prepare(lease) = result else {
            return Err(rejected(
                "empty Windows cache did not yield a preparation lease",
            ));
        };
        assert!(lease
            .directory
            .join(format!("{}.lock", Selection::new(&asset).key(2).unwrap()))
            .is_file());
    }
    println!("Windows cache evidence: the real cache prepared and reopened its native private root and lock.");
    Ok(())
}

#[cfg(test)]
pub(super) mod selection_tests {
    use super::*;
    use crate::{
        ArchiveFormat, BuildVariant, PinnedProgramSpec, ProgramArchitecture, ProgramOs,
        ProgramTarget,
    };
    use std::io::Write;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn cache_failure<T>(err: Error) -> T {
        let code = err.io_error().map(|e| (e.kind(), e.raw_os_error()));
        if let Error::LocalIo { operation, .. } = err {
            panic!("{operation} {code:?}");
        }
        panic!("{:?} {code:?}", err.category());
    }

    fn variant(
        spec: &PinnedProgramSpec,
        url: crate::releases::DownloadSourceUrl,
        bytes: u64,
    ) -> PinnedProgramSpec {
        PinnedProgramSpec::new(
            spec.version().clone(),
            spec.target(),
            url,
            bytes,
            spec.archive_sha256().to_owned(),
            spec.format(),
            spec.executable_name().into(),
        )
    }
    fn two_member_archive(input: &Path) -> (Vec<u8>, PinnedProgramSpec) {
        let mut writer = rawzip::ZipArchiveWriter::new(File::create(input).unwrap());
        for marker in ['A', 'B'] {
            let mut binary = [0; 64];
            binary[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
            binary[16] = 2;
            binary[18] = 62;
            binary[63] = marker as u8;
            let name = format!("{marker}/verysync");
            let (mut entry, config) = writer
                .new_file(&name)
                .unix_permissions(0o100700)
                .start()
                .unwrap();
            let mut content = config.wrap(&mut entry);
            content.write_all(&binary).unwrap();
            let (_, descriptor) = content.finish().unwrap();
            entry.finish(descriptor).unwrap();
        }
        writer.finish().unwrap();
        let bytes = fs::read(input).unwrap();
        let spec = PinnedProgramSpec::new(
            crate::PinnedVersion::new("v2.33.2").unwrap(),
            ProgramTarget::new(
                ProgramOs::Linux,
                ProgramArchitecture::Amd64,
                BuildVariant::Standard,
            ),
            "https://example.invalid/A.zip".parse().unwrap(),
            bytes.len() as u64,
            hex(&Sha256::digest(&bytes)),
            ArchiveFormat::Zip,
            "verysync".into(),
        );
        (bytes, spec)
    }

    async fn request(listener: &tokio::net::TcpListener) -> tokio::net::TcpStream {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            assert!(header.len() < 4096);
            header.push(stream.read_u8().await.unwrap());
        }
        assert!(header.starts_with(b"GET "));
        stream
    }

    async fn respond(mut stream: tokio::net::TcpStream, bytes: &[u8]) {
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bytes.len()
        );
        stream.write_all(header.as_bytes()).await.unwrap();
        stream.write_all(bytes).await.unwrap();
    }

    #[cfg_attr(not(windows), tokio::test)]
    pub(in crate::managed) async fn concurrent_slots_publish_and_cancel_independently() {
        for cancel in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let (bytes, mut spec) = two_member_archive(&temp.path().join("input"));
            let a = OfficialProgram::from_pinned_manifest(spec.clone()).unwrap();
            spec = variant(
                &spec,
                "https://example.invalid/B.zip".parse().unwrap(),
                spec.archive_bytes(),
            );
            let b = OfficialProgram::from_pinned_manifest(spec).unwrap();
            let listener = crate::internal::test_net::bind_loopback_excluding_default_async()
                .await
                .unwrap();
            let source = format!("http://{}/archive", listener.local_addr().unwrap());
            let cache = ProgramCache::new(
                crate::LocalAbsolutePath::parse(temp.path().join("cache")).unwrap(),
            )
            .unwrap()
            .source_url(source.parse().unwrap());

            // The worker signals readiness only after pinning the generation and parent.
            // Withhold B's response until A has committed under those independent pins.
            let mut pending = Box::pin(cache.resolve(b.clone(), CachePolicy::DownloadMissing));
            let paused = tokio::select! {
                stream = request(&listener) => stream,
                result = &mut pending => panic!("B ended before its request: {result:?}"),
            };
            let mut first = Box::pin(cache.resolve(a.clone(), CachePolicy::DownloadMissing));
            tokio::select! {
                () = async { respond(request(&listener).await, &bytes).await } => (),
                result = &mut first => panic!("A ended before its response: {result:?}"),
            }
            assert_eq!(
                first.await.unwrap_or_else(cache_failure).status(),
                CacheStatus::Downloaded
            );
            if cancel {
                drop(pending);
                drop(paused);
                // Reacquiring the slot waits for the cancelled worker to release its lease.
                assert!(matches!(
                    cache.resolve(b, CachePolicy::Offline).await,
                    Err(Error::CacheMiss { .. })
                ));
            } else {
                respond(paused, &bytes).await;
                assert_eq!(pending.await.unwrap().status(), CacheStatus::Downloaded);
                let hit = cache.resolve(b, CachePolicy::Offline).await.unwrap();
                assert_eq!(fs::read(hit.program().path()).unwrap()[63], b'B');
            }
            #[cfg(windows)]
            {
                let junction = temp.path().join("redirect");
                assert!(std::process::Command::new("cmd.exe")
                    .current_dir(temp.path())
                    .args(["/D", "/C", "mklink", "/J", "redirect", "cache"])
                    .status()
                    .unwrap()
                    .success());
                let redirected =
                    ProgramCache::new(crate::LocalAbsolutePath::parse(&junction).unwrap()).unwrap();
                assert!(matches!(
                    redirected.resolve(a.clone(), CachePolicy::Offline).await,
                    Err(Error::SafetyRejected {
                        rule: crate::SafetyRule::UnsafePath,
                        ..
                    })
                ));
                fs::remove_dir(junction).unwrap();
            }
            let hit = cache.resolve(a, CachePolicy::Offline).await.unwrap();
            assert_eq!(fs::read(hit.program().path()).unwrap()[63], b'A');
            let inventory = cache
                .inventory(Vec::new(), crate::managed::InventoryLimit::new(32).unwrap())
                .await
                .unwrap();
            assert_eq!(inventory.generations.len(), if cancel { 1 } else { 2 });
        }
    }

    #[tokio::test]
    async fn same_container_different_members_have_independent_verified_slots() {
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("input");
        let (bytes, mut spec) = two_member_archive(&input);
        let a = OfficialProgram::from_pinned_manifest(spec.clone()).unwrap();
        spec = variant(
            &spec,
            "https://example.invalid/B.zip".parse().unwrap(),
            spec.archive_bytes(),
        );
        let b = OfficialProgram::from_pinned_manifest(spec.clone()).unwrap();
        let direct = crate::managed::LocalArchiveOptions::new(
            b.clone(),
            crate::LocalAbsolutePath::parse(input).unwrap(),
            crate::LocalAbsolutePath::parse(temp.path().join("direct")).unwrap(),
        )
        .unwrap()
        .prepare()
        .await
        .unwrap();
        assert_eq!(fs::read(direct.program().path()).unwrap()[63], b'B');
        let listener = crate::internal::test_net::bind_loopback_excluding_default_async()
            .await
            .unwrap();
        let cache =
            ProgramCache::new(crate::LocalAbsolutePath::parse(temp.path().join("cache")).unwrap())
                .unwrap()
                .source_url(
                    format!("http://{}/archive", listener.local_addr().unwrap())
                        .parse()
                        .unwrap(),
                );
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                respond(request(&listener).await, &bytes).await;
            }
        });
        for (asset, marker) in [(&a, b'A'), (&b, b'B')] {
            assert!(matches!(
                cache.resolve(asset.clone(), CachePolicy::Offline).await,
                Err(Error::CacheMiss { .. })
            ));
            let hit = cache
                .resolve(asset.clone(), CachePolicy::DownloadMissing)
                .await
                .unwrap_or_else(cache_failure);
            assert_eq!(hit.status(), CacheStatus::Downloaded);
            assert_eq!(fs::read(hit.program().path()).unwrap()[63], marker);
        }
        server.await.unwrap();
        spec = variant(
            &spec,
            "https://mirror-2.invalid/other/prefix/A.zip"
                .parse()
                .unwrap(),
            spec.archive_bytes(),
        );
        let mirror = OfficialProgram::from_pinned_manifest(spec.clone()).unwrap();
        for (asset, marker) in [(a, b'A'), (b, b'B'), (mirror, b'A')] {
            let hit = cache.resolve(asset, CachePolicy::Offline).await.unwrap();
            assert_eq!(hit.status(), CacheStatus::VerifiedHit);
            assert_eq!(fs::read(hit.program().path()).unwrap()[63], marker);
        }
        let inventory = cache
            .inventory(Vec::new(), crate::managed::InventoryLimit::new(32).unwrap())
            .await
            .unwrap();
        assert_eq!(inventory.generations.len(), 2);
        assert!(inventory
            .generations
            .iter()
            .all(|generation| generation.role == CacheGenerationRole::Current));
        let short = variant(&spec, spec.url().clone(), 1);
        assert!(matches!(
            cache
                .resolve(
                    OfficialProgram::from_pinned_manifest(short).unwrap(),
                    CachePolicy::Offline
                )
                .await,
            Err(Error::CacheMiss { .. })
        ));
        spec = spec.with_binary_sha256("00".repeat(32));
        assert!(matches!(
            cache
                .resolve(
                    OfficialProgram::from_pinned_manifest(spec).unwrap(),
                    CachePolicy::Offline
                )
                .await,
            Err(Error::InvalidArtifact { .. })
        ));
    }

    #[tokio::test]
    async fn missing_indexed_members_require_one_download_and_a_new_generation() {
        let temp = tempfile::tempdir().unwrap();
        let (bytes, spec) = two_member_archive(&temp.path().join("input"));
        let asset = OfficialProgram::from_pinned_manifest(spec).unwrap();
        let listener = crate::internal::test_net::bind_loopback_excluding_default_async()
            .await
            .unwrap();
        let cache =
            ProgramCache::new(crate::LocalAbsolutePath::parse(temp.path().join("cache")).unwrap())
                .unwrap()
                .source_url(
                    format!("http://{}/archive", listener.local_addr().unwrap())
                        .parse()
                        .unwrap(),
                );
        let download = || async {
            let (hit, ()) = tokio::try_join!(
                cache.resolve(asset.clone(), CachePolicy::DownloadMissing),
                async {
                    respond(request(&listener).await, &bytes).await;
                    Ok(())
                }
            )
            .unwrap_or_else(cache_failure);
            assert_eq!(hit.status(), CacheStatus::Downloaded);
            hit.program().path().to_owned()
        };
        let mut current = download().await;
        for remove_directory in [false, true] {
            let old = current.parent().unwrap();
            if remove_directory {
                fs::remove_dir_all(old).unwrap();
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&current, fs::Permissions::from_mode(0o000)).unwrap();
                    // Privileged test runners can bypass mode bits. Force a native open error there too.
                    let expected = match File::open(&current) {
                        Err(error) => {
                            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
                            libc::EACCES
                        }
                        Ok(_) => {
                            fs::remove_file(&current).unwrap();
                            std::os::unix::fs::symlink(&current, &current).unwrap();
                            libc::ELOOP
                        }
                    };
                    for policy in [CachePolicy::Offline, CachePolicy::DownloadMissing] {
                        assert!(matches!(
                            cache.resolve(asset.clone(), policy).await,
                            Err(Error::LocalIo { source, .. }) if source.raw_os_error() == Some(expected)
                        ));
                    }
                }
                fs::remove_file(&current).unwrap();
            }
            let provenance = old.join(GENERATION_RECORD);
            let original = (!remove_directory).then(|| fs::read(&provenance).unwrap());
            assert!(matches!(
                cache.resolve(asset.clone(), CachePolicy::Offline).await,
                Err(Error::InvalidArtifact { .. })
            ));
            let invalid = cache.root.join(PROGRAM_CACHE_MARKER).join("invalid.json");
            native::create_private(&invalid).unwrap();
            assert!(
                !cache
                    .inventory(vec![], crate::managed::InventoryLimit::new(32).unwrap())
                    .await
                    .unwrap()
                    .indexes_complete
            );
            assert!(matches!(
                cache
                    .resolve(asset.clone(), CachePolicy::DownloadMissing)
                    .await,
                Err(Error::LimitExceeded {
                    resource: crate::LimitResource::InventoryEntries,
                    ..
                })
            ));
            fs::remove_file(invalid).unwrap();
            let next = download().await;
            assert_ne!(next.parent().unwrap(), old);
            assert!(!current.exists());
            if let Some(original) = original {
                assert_eq!(fs::read(provenance).unwrap(), original);
            } else {
                assert!(!old.exists());
            }
            let hit = cache
                .resolve(asset.clone(), CachePolicy::Offline)
                .await
                .unwrap();
            assert_eq!(hit.status(), CacheStatus::VerifiedHit);
            assert_eq!(hit.program().path(), next);
            current = next;
        }
    }

    #[tokio::test]
    async fn seventeen_contenders_release_all_pool_permits_before_commit() {
        let temp = tempfile::tempdir().unwrap();
        let (bytes, spec) = two_member_archive(&temp.path().join("input"));
        let asset = OfficialProgram::from_pinned_manifest(spec).unwrap();
        let listener = crate::internal::test_net::bind_loopback_excluding_default_async()
            .await
            .unwrap();
        let url: crate::releases::DownloadSourceUrl =
            format!("http://{}/archive", listener.local_addr().unwrap())
                .parse()
                .unwrap();
        let cache =
            ProgramCache::new(crate::LocalAbsolutePath::parse(temp.path().join("cache")).unwrap())
                .unwrap()
                .timeout(crate::NonZeroTimeout::from_secs(8).unwrap())
                .source_url(url.clone());
        assert!(cache
            .clone()
            .fallback_sources(vec![url.clone(); 17])
            .is_err());
        assert!(DownloadOptions::new(
            asset.clone(),
            crate::LocalAbsolutePath::parse(temp.path().join("direct")).unwrap()
        )
        .unwrap()
        .fallback_sources(vec![url; 17])
        .is_err());
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..18 {
            let cache = cache.clone();
            let asset = asset.clone();
            tasks.spawn(async move { cache.resolve(asset, CachePolicy::DownloadMissing).await });
        }
        let stream = request(&listener).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        respond(stream, &bytes).await;
        let mut hits = 0;
        while let Some(result) = tasks.join_next().await {
            hits += usize::from(
                result.unwrap().unwrap_or_else(cache_failure).status() == CacheStatus::VerifiedHit,
            );
        }
        assert_eq!(hits, 17);
    }

    #[tokio::test]
    async fn cache_quota_cleanup_and_prune_require_complete_attribution() {
        use inventory::CachePruneOptions;
        let temp = tempfile::tempdir().unwrap();
        let (bytes, spec) = two_member_archive(&temp.path().join("input"));
        let asset = OfficialProgram::from_pinned_manifest(spec).unwrap();
        let listener = crate::internal::test_net::bind_loopback_excluding_default_async()
            .await
            .unwrap();
        let cache =
            ProgramCache::new(crate::LocalAbsolutePath::parse(temp.path().join("cache")).unwrap())
                .unwrap()
                .source_url(
                    format!("http://{}/archive", listener.local_addr().unwrap())
                        .parse()
                        .unwrap(),
                );
        let limited = cache.clone().quota(CacheQuota::new(Some(1), None).unwrap());
        assert!(matches!(
            limited
                .resolve(asset.clone(), CachePolicy::DownloadMissing)
                .await,
            Err(Error::LimitExceeded {
                resource: crate::LimitResource::CacheBytes,
                limit: 1,
                ..
            })
        ));
        let marker = cache.root.join(PROGRAM_CACHE_MARKER);
        let residue = marker.join(format!("preparing-{}", random_id().unwrap()));
        native::create_directory(&residue).unwrap();
        native::create_private(&residue.join("archive.part")).unwrap();
        let invalid = marker.join("invalid.json");
        native::create_private(&invalid).unwrap();
        let cleanup = cache.clone().auto_cleanup(CacheAutoCleanup::Conservative);
        assert!(
            !cleanup
                .inventory(vec![], crate::managed::InventoryLimit::new(32).unwrap())
                .await
                .unwrap()
                .indexes_complete
        );
        assert!(cleanup
            .resolve(asset.clone(), CachePolicy::DownloadMissing)
            .await
            .is_err());
        assert!(residue.exists());
        let options =
            CachePruneOptions::new(true, InventoryLimit::new(3).unwrap(), vec![]).unwrap();
        assert!(matches!(
            cache.prune_retained(options).await,
            Err(Error::LimitExceeded {
                resource: crate::LimitResource::InventoryEntries,
                limit: 3,
                ..
            })
        ));
        assert!(residue.exists());
        fs::remove_file(invalid).unwrap();
        let serve = async { respond(request(&listener).await, &bytes).await };
        let (program, ()) = tokio::join!(
            cleanup.resolve(asset.clone(), CachePolicy::DownloadMissing),
            serve
        );
        let program = program.unwrap_or_else(cache_failure);
        assert!(!residue.exists());
        assert!(CachePruneOptions::new(false, InventoryLimit::default(), vec![]).is_err());
        let index = marker.join(format!("{}.json", Selection::new(&asset).key(2).unwrap()));
        fs::remove_file(index).unwrap();
        let one = cache.clone().quota(CacheQuota::new(None, Some(1)).unwrap());
        assert!(matches!(
            one.resolve(asset, CachePolicy::DownloadMissing).await,
            Err(Error::LimitExceeded {
                resource: crate::LimitResource::InventoryEntries,
                limit: 1,
                ..
            })
        ));
        for (references, count) in [
            (vec![CacheProgramReference::rollback(&program)], 0),
            (vec![], 1),
        ] {
            let options =
                CachePruneOptions::new(true, InventoryLimit::default(), references).unwrap();
            assert_eq!(
                cache.prune_retained(options).await.unwrap().removed(),
                count
            );
        }
        assert!(!program.program().path().exists());
    }

    #[tokio::test]
    async fn caller_data_is_never_adopted_as_a_cache() -> Result<()> {
        let temp = tempfile::tempdir().expect("caller directory fixture");
        let root = native::private_test_directory(temp.path());
        let sample = root.join("retain");
        fs::write(&sample, b"synthetic caller data").expect("create caller file");
        let cache = ProgramCache::new(crate::LocalAbsolutePath::parse(&root)?)?;
        let result = cache
            .resolve(
                crate::official_programs()?.remove(0),
                CachePolicy::DownloadMissing,
            )
            .await;
        assert!(matches!(result, Err(Error::PreconditionFailed { .. })));
        assert_eq!(
            fs::read(sample).expect("read caller file"),
            b"synthetic caller data"
        );
        assert_eq!(
            fs::read_dir(root).expect("list caller directory").count(),
            1
        );
        Ok(())
    }

    #[tokio::test]
    async fn legacy_hit_requires_catalog_provenance_and_absent_v2_index() {
        let temp = tempfile::tempdir().unwrap();
        let root = native::private_test_directory(temp.path());
        let marker = root.join(PROGRAM_CACHE_MARKER);
        native::create_directory(&marker).unwrap();
        let asset = crate::official_programs().unwrap().remove(0);
        let generation = format!("generation-{}", random_id().unwrap());
        let directory = marker.join(&generation);
        native::create_directory(&directory).unwrap();
        let mut file = native::create_private(&directory.join(asset.executable_name())).unwrap();
        file.write_all(b"fixture").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        drop(file);
        let key = hex(&asset.archive_sha256());
        let index = serde_json::json!({"schema":1,"version":asset.version().as_str(),"target":asset.target().id(),"archive_sha256":asset.archive_sha256(),"generation":generation,"executable_bytes":7,"executable_sha256":<[u8;32]>::from(Sha256::digest(b"fixture"))});
        native::create_private(&marker.join(format!("{key}.lock"))).unwrap();
        native::create_private(&marker.join(format!("{key}.json")))
            .unwrap()
            .write_all(index.to_string().as_bytes())
            .unwrap();
        let cache = ProgramCache::new(crate::LocalAbsolutePath::parse(root).unwrap()).unwrap();
        assert_eq!(
            cache
                .resolve(asset.clone(), CachePolicy::Offline)
                .await
                .unwrap()
                .status(),
            CacheStatus::VerifiedHit
        );
        let custom = OfficialProgram::from_pinned_manifest(PinnedProgramSpec::new(
            asset.version().clone(),
            asset.target(),
            asset.download_url().as_str().parse().unwrap(),
            asset.archive_bytes(),
            key,
            asset.archive_format(),
            asset.executable_name().into(),
        ))
        .unwrap();
        assert!(matches!(
            cache.resolve(custom, CachePolicy::Offline).await,
            Err(Error::CacheMiss { .. })
        ));
        let slot = Selection::new(&asset).key(2).unwrap();
        native::create_private(&marker.join(format!("{slot}.lock"))).unwrap();
        native::create_private(&marker.join(format!("{slot}.json"))).unwrap();
        assert!(matches!(
            cache.resolve(asset, CachePolicy::Offline).await,
            Err(Error::InvalidArtifact { .. })
        ));
    }
}

#[cfg(test)]
#[test]
fn expired_cache_budget_is_distinct_from_zero_download_input() {
    let expired = Instant::now();
    assert!(matches!(
        remaining_until(expired.into(), RESOLVE),
        Err(Error::Timeout {
            operation: RESOLVE,
            ..
        })
    ));
    assert!(matches!(
        crate::NonZeroTimeout::new(Duration::ZERO),
        Err(Error::InvalidInput { .. })
    ));
}

#[cfg(test)]
#[tokio::test]
async fn missing_cache_and_archive_errors_identify_the_public_operation() -> Result<()> {
    let root = tempfile::tempdir().unwrap();
    let missing = crate::LocalAbsolutePath::new(root.path().join("missing"))?;
    let cache = ProgramCache::new(missing.clone())?;
    let asset = crate::releases::official_programs()?.remove(0);
    let options = CachePruneOptions::new(true, InventoryLimit::default(), vec![])?;
    let output = crate::LocalAbsolutePath::new(root.path().join("output"))?;
    let local = crate::LocalArchiveOptions::new(asset.clone(), missing.clone(), output.clone())?;
    let download = DownloadOptions::new(
        asset.clone(),
        crate::LocalAbsolutePath::new(missing.as_path().join("output"))?,
    )?;
    for (error, entry) in [
        (
            cache
                .inventory(vec![], InventoryLimit::default())
                .await
                .unwrap_err(),
            "ProgramCache::inventory",
        ),
        (
            cache.prune_retained(options).await.unwrap_err(),
            "ProgramCache::prune_retained",
        ),
        (
            local.prepare().await.unwrap_err(),
            "LocalArchiveOptions::prepare",
        ),
        (
            download.prepare().await.unwrap_err(),
            "DownloadOptions::prepare",
        ),
    ] {
        assert!(matches!(error, Error::LocalIo { .. }), "{error:?}");
        assert_eq!(error.location().entry(), entry);
        assert_eq!(error.location().parameter(), None);
        assert_eq!(error.stage(), crate::ErrorStage::Persist);
        assert!(std::error::Error::source(&error).is_some());
    }
    let miss = cache
        .resolve(asset, CachePolicy::Offline)
        .await
        .unwrap_err();
    assert!(matches!(miss, Error::CacheMiss { .. }));
    assert_eq!(miss.location().entry(), "ProgramCache::resolve");
    assert_eq!(miss.location().parameter(), None);
    assert!(!missing.as_path().exists());
    assert!(!output.as_path().exists());
    Ok(())
}
