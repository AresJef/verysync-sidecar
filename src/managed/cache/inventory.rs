//! Bounded cache inventory, admission and explicit generation cleanup.

use super::{
    check, io, native, owner, rejected, valid_generation, CacheAutoCleanup, CacheLease, CacheQuota,
    CachedProgram, Cancel, Index, InventoryLimit, ProgramCache, GENERATION_RECORD, MAX_PROGRAM,
    PROGRAM_CACHE_MARKER,
};
use crate::{
    internal::{fs_safe, limits::MAX_READ_DIR_HARD_CAP},
    ManagedInstance, OfficialProgram, Result,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt, fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{atomic::AtomicBool, Arc},
    time::Instant,
};

crate::internal::redact::private_debug!(CacheProgramReference);

/// Positive use evidence that an application can supply to a read-only inventory.
#[derive(Clone)]
pub struct CacheProgramReference {
    path: PathBuf,
    sha256: Option<[u8; 32]>,
    running: bool,
}

impl CacheProgramReference {
    /// Capture the program identity from an active managed owner, if it has no exit report.
    /// This observation can become stale after it is taken.
    pub fn running(instance: &ManagedInstance) -> Option<Self> {
        instance.exit_snapshot().is_none().then(|| Self {
            path: instance.selected_program().path().to_owned(),
            sha256: Some(instance.program_info().sha256),
            running: true,
        })
    }

    /// Mark an exact previously verified cache program as a caller-retained rollback option.
    pub fn rollback(program: &CachedProgram) -> Self {
        Self {
            path: program.program.path().to_owned(),
            sha256: program.program.expected_sha256,
            running: false,
        }
    }
}

/// Role established for a cache directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CacheGenerationRole {
    /// A current cache index and the executable's measured bytes agree.
    Current,
    /// This generation retains its own provenance after the current index moved.
    Retained,
    /// An executable was found, but the generation or its use could not be attributed.
    Unknown,
}

/// One observed cache directory; all entries remain protected by this read-only API.
#[non_exhaustive]
pub struct CacheGeneration {
    directory: PathBuf,
    measured: Option<(native::FileStamp, native::FileStamp)>,
    /// Whether the current index, retained record, or neither was verified.
    pub role: CacheGenerationRole,
    /// Version from verified cache metadata, when available.
    pub version: Option<String>,
    /// Actual executable digest, when the expected file could be inspected safely.
    pub executable_sha256: Option<[u8; 32]>,
    /// Measured logical bytes of files in the expected generation layout.
    pub logical_bytes: Option<u64>,
    /// A caller-supplied observation matched the same path and executable digest.
    pub observed_running: bool,
    /// A caller-supplied rollback reference matched the same path and digest.
    pub rollback_retained: bool,
}

impl CacheGeneration {
    /// The exact native location from the selected cache, including unknown directories.
    pub fn directory(&self) -> &Path {
        &self.directory
    }
}

impl fmt::Debug for CacheGeneration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CacheGeneration")
            .field("role", &self.role)
            .field("version", &self.version)
            .field("logical_bytes", &self.logical_bytes)
            .field("observed_running", &self.observed_running)
            .field("rollback_retained", &self.rollback_retained)
            .finish_non_exhaustive()
    }
}

/// Read-only result from one cache scan.
#[derive(Debug)]
#[non_exhaustive]
pub struct CacheInventory {
    /// Observed generation and unknown directories.
    pub generations: Vec<CacheGeneration>,
    /// Sum of measured bytes in the observed cache generation directories.
    pub known_generation_bytes: u64,
    /// Whether both the directory scan and the index census were complete.
    pub complete: bool,
    /// Whether the complete index census was available.
    pub indexes_complete: bool,
}

impl ProgramCache {
    /// Inspect existing cache generations only. This never downloads, starts a
    /// program, creates a lock/index, or removes old files.
    ///
    /// The entry limit applies to the marker directory scan. Running and rollback
    /// flags require affirmative evidence. A missing flag may include a persistent
    /// core whose original owner has exited or whose use you cannot observe.
    ///
    /// A bounded scan can return `Ok` with `complete == false`. An incomplete
    /// index census also sets `indexes_complete` to false. Check both flags
    /// before treating an unlisted generation as absent.
    ///
    /// # Errors
    ///
    /// Passing more than 256 references returns `LimitExceeded` for `LimitResource::InputItems`.
    /// Opening or scanning the cache can return `LocalIo`.
    pub async fn inventory(
        &self,
        references: Vec<CacheProgramReference>,
        max_entries: InventoryLimit,
    ) -> Result<CacheInventory> {
        const ENTRY: crate::ErrorLocation =
            crate::ErrorLocation::new("ProgramCache::inventory", None);
        crate::error::request_scope(&ENTRY, async move {
            let max_entries = max_entries.get();
            if references.len() > 256 {
                return Err(crate::Error::LimitExceeded {
                    resource: crate::LimitResource::InputItems,
                    limit: 256,
                    context: crate::error::context!(
                        "ProgramCache::inventory",
                        Validate,
                        Some("references")
                    ),
                });
            }
            crate::error::require_runtime(crate::ErrorContext::new(
                &ENTRY,
                crate::ErrorStage::Preflight,
            ))?;
            let root = self.root.clone();
            let deadline = Instant::now()
                .checked_add(self.timeout)
                .ok_or_else(|| rejected("invalid cache inventory deadline"))?;
            let cancelled = Arc::new(AtomicBool::new(false));
            let _cancel = Cancel(cancelled.clone());
            owner(&ENTRY, deadline, move || {
                observe(&root, &references, max_entries, &cancelled, deadline)
            })
            .await
        })
        .await
    }
}

fn observe(
    root: &Path,
    references: &[CacheProgramReference],
    max_entries: usize,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<CacheInventory> {
    let _root = native::retain_private_directory(root)
        .map_err(|error| io("open the private cache root for inventory", error))?;
    let marker = root.join(PROGRAM_CACHE_MARKER);
    let _marker = native::retain_private_directory(&marker)
        .map_err(|error| io("open the existing cache marker for inventory", error))?;
    let Census {
        indexes,
        directories,
        complete,
        indexes_complete,
    } = scan(&marker, max_entries, cancelled, deadline)?;
    let mut generations = Vec::new();
    for directory in directories {
        check(cancelled, deadline)?;
        let current = directory
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| indexes.get(name));
        let mut entry = generation(directory, current, references, cancelled, deadline)?;
        if !indexes_complete && entry.role == CacheGenerationRole::Retained {
            entry.role = CacheGenerationRole::Unknown;
        }
        generations.push(entry);
    }
    let known_generation_bytes = generations
        .iter()
        .filter_map(|entry| entry.logical_bytes)
        .fold(0u64, u64::saturating_add);
    Ok(CacheInventory {
        generations,
        known_generation_bytes,
        complete: complete && indexes_complete,
        indexes_complete,
    })
}

struct Census {
    directories: Vec<PathBuf>,
    indexes: BTreeMap<String, Index>,
    complete: bool,
    indexes_complete: bool,
}

fn scan(marker: &Path, limit: usize, cancelled: &AtomicBool, deadline: Instant) -> Result<Census> {
    let mut census = Census {
        directories: Vec::new(),
        indexes: BTreeMap::new(),
        complete: true,
        indexes_complete: true,
    };
    let entries = fs::read_dir(marker).map_err(|e| io("list cache entries", e))?;
    for (number, entry) in entries.take(MAX_READ_DIR_HARD_CAP).enumerate() {
        check(cancelled, deadline)?;
        if number + 1 == MAX_READ_DIR_HARD_CAP {
            census.indexes_complete = false;
            census.complete = false;
        }
        let entry = entry.map_err(|e| io("inspect cache entry", e))?;
        let kind = entry
            .file_type()
            .map_err(|e| io("inspect cache entry type", e))?;
        let path = entry.path();
        if path.extension().is_some_and(|ext| ext == "json") {
            if !kind.is_file() || census.indexes.len() == limit {
                census.indexes_complete = false;
                continue;
            }
            let Some((index, _)) = read_record(&path)? else {
                census.indexes_complete = false;
                continue;
            };
            let key = index
                .selection
                .key(index.schema)
                .ok_or_else(|| rejected("invalid cache index key"))?;
            if entry.file_name() != std::ffi::OsStr::new(&format!("{key}.json"))
                || census
                    .indexes
                    .insert(index.generation.clone(), index)
                    .is_some()
            {
                census.indexes_complete = false;
            }
        } else if kind.is_dir() || kind.is_symlink() {
            if census.directories.len() == limit {
                census.complete = false;
            } else {
                census.directories.push(path);
            }
        }
    }
    census.directories.sort_unstable();
    Ok(census)
}

fn read_record(path: &Path) -> Result<Option<(Index, native::FileStamp)>> {
    let file = match fs_safe::open_private(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io("open cache record", e)),
    };
    let stamp = native::observed_file_stamp(&file).map_err(|e| io("identify cache record", e))?;
    let mut bytes = Vec::new();
    (&file)
        .take(16 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io("read cache record", e))?;
    if bytes.len() > 16 * 1024
        || native::observed_file_stamp(&file).map_err(|e| io("recheck cache record", e))? != stamp
    {
        return Ok(None);
    }
    let Ok(index) = serde_json::from_slice::<Index>(&bytes) else {
        return Ok(None);
    };
    Ok((index.selection.key(index.schema).is_some()
        && valid_generation(&index.generation)
        && index.executable_bytes > 0
        && index.executable_bytes <= MAX_PROGRAM
        && index.selection.version.len() <= 40
        && index.selection.version.starts_with('v')
        && index
            .selection
            .version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-+".contains(&byte)))
    .then_some((index, stamp)))
}

fn generation(
    directory: PathBuf,
    current: Option<&Index>,
    references: &[CacheProgramReference],
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<CacheGeneration> {
    let mut result = CacheGeneration {
        directory,
        measured: None,
        role: CacheGenerationRole::Unknown,
        version: None,
        executable_sha256: None,
        logical_bytes: None,
        observed_running: false,
        rollback_retained: false,
    };
    let _directory = match native::retain_private_directory(&result.directory) {
        Ok(value) => value,
        Err(e) if e.raw_os_error().is_none() || e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(result)
        }
        Err(e) => return Err(io("inspect cache generation", e)),
    };
    let provenance_path = result.directory.join(GENERATION_RECORD);
    let (retained, provenance) = read_record(&provenance_path)?.unzip();
    let name = current
        .or(retained.as_ref())
        .and_then(|index| index.selection.executable_name.as_deref())
        .unwrap_or(if cfg!(windows) {
            "verysync.exe"
        } else {
            "verysync"
        });
    if !crate::releases::clean_name(name) {
        return Ok(result);
    }
    let executable = result.directory.join(name);
    let mut file = match native::open_private(&executable, true) {
        Ok(value) => value,
        Err(e) if e.raw_os_error().is_none() || e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(result)
        }
        Err(e) => return Err(io("inspect cache generation", e)),
    };
    let stamp = native::observed_file_stamp(&file).map_err(|e| io("inspect generation file", e))?;
    if stamp.bytes == 0 || stamp.bytes > MAX_PROGRAM || stamp.links != 1 {
        return Ok(result);
    }
    let mut digest = Sha256::new();
    let mut left = stamp.bytes;
    let mut buffer = [0; 64 * 1024];
    while left != 0 {
        check(cancelled, deadline)?;
        let next = left.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..next])
            .map_err(|e| io("read generation file", e))?;
        left -= next as u64;
        digest.update(&buffer[..next]);
    }
    if native::observed_file_stamp(&file).map_err(|e| io("recheck generation file", e))? != stamp {
        return Ok(result);
    }
    let digest: [u8; 32] = digest.finalize().into();
    result.executable_sha256 = Some(digest);
    let provenance_size = provenance.map_or(0, |record| record.bytes);
    result.measured = provenance.map(|record| (stamp, record));
    let expected_entries = if provenance_size == 0 { 1 } else { 2 };
    let observed_entries = fs::read_dir(&result.directory)
        .map_err(|error| io("count generation entries", error))?
        .take(expected_entries + 1)
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|error| io("inspect generation directory contents", error))?
        .len();
    if observed_entries == expected_entries {
        result.logical_bytes = Some(stamp.bytes + provenance_size);
    }
    let matches = |index: &&Index| {
        index
            .selection
            .executable_name
            .as_deref()
            .is_none_or(|expected| expected == name)
            && index.executable_bytes == stamp.bytes
            && index.executable_sha256 == digest
            && result
                .directory
                .file_name()
                .is_some_and(|name| name == std::ffi::OsStr::new(&index.generation))
    };
    if let Some(index) = current.filter(matches) {
        result.role = CacheGenerationRole::Current;
        result.version = Some(index.selection.version.clone());
    } else if let Some(index) = retained
        .as_ref()
        .filter(|index| current.is_none() && matches(index))
    {
        result.role = CacheGenerationRole::Retained;
        result.version = Some(index.selection.version.clone());
    }
    for reference in references
        .iter()
        .filter(|entry| entry.sha256 == Some(digest))
    {
        let observed = match native::open_private(&reference.path, true) {
            Ok(file) => {
                native::observed_file_stamp(&file).map_err(|e| io("identify cache reference", e))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io("open cache reference", e)),
        };
        if observed.identity == stamp.identity {
            result.observed_running |= reference.running;
            result.rollback_retained |= !reference.running;
        }
    }
    Ok(result)
}

fn writable(census: &Census) -> Result<()> {
    if !census.indexes_complete || !census.complete {
        return Err(crate::Error::LimitExceeded {
            resource: crate::LimitResource::InventoryEntries,
            limit: InventoryLimit::default().get(),
            context: crate::error::context!("ProgramCache::inventory", Preflight),
        });
    }
    Ok(())
}

fn check_quota(
    quota: CacheQuota,
    census: &Census,
    new_bytes: u64,
    preparing: Option<&Path>,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<()> {
    writable(census)?;
    if !quota.enabled() {
        return Ok(());
    }
    let mut total = new_bytes;
    let mut count = 1;
    for directory in &census.directories {
        if Some(directory.as_path()) == preparing {
            continue;
        }
        let current = directory
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|name| census.indexes.get(name));
        let entry = generation(directory.clone(), current, &[], cancelled, deadline)?;
        if entry.role == CacheGenerationRole::Unknown {
            return Err(rejected(
                "unknown cache generation prevents quota accounting",
            ));
        }
        total = entry
            .logical_bytes
            .and_then(|bytes| bytes.checked_add(total))
            .ok_or_else(|| rejected("cannot measure cache generation commitments"))?;
        count += 1;
    }
    if let Some(limit) = quota.max_generations.filter(|limit| count > *limit) {
        return Err(crate::Error::LimitExceeded {
            resource: crate::LimitResource::InventoryEntries,
            limit,
            context: crate::error::context!("ProgramCache::resolve", Preflight),
        });
    }
    if let Some(limit) = quota.max_total_bytes.filter(|limit| total > *limit) {
        return Err(crate::Error::LimitExceeded {
            resource: crate::LimitResource::CacheBytes,
            limit: usize::try_from(limit).unwrap_or(usize::MAX),
            context: crate::error::context!("ProgramCache::resolve", Preflight),
        });
    }
    Ok(())
}

pub(super) fn verify_indexes(
    marker: &Path,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<()> {
    writable(&scan(
        marker,
        InventoryLimit::default().get(),
        cancelled,
        deadline,
    )?)
}

pub(super) fn admit(
    cache: &ProgramCache,
    asset: &OfficialProgram,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<()> {
    let marker = cache.root.join(PROGRAM_CACHE_MARKER);
    let limit = InventoryLimit::default().get();
    let mut census = scan(&marker, limit, cancelled, deadline)?;
    writable(&census)?;
    if matches!(cache.cleanup, CacheAutoCleanup::Conservative) {
        let until = deadline.min(Instant::now() + std::time::Duration::from_secs(2));
        let mut removed = 0;
        for path in &census.directories {
            if removed == 8 || Instant::now() >= until {
                break;
            }
            check(cancelled, deadline)?;
            if is_preparing(path) && remove_known(path, None)? {
                removed += 1;
            }
        }
        census = scan(&marker, limit, cancelled, deadline)?;
    }
    if census.directories.len() == limit {
        return Err(rejected(
            "cache inventory has no room for another generation",
        ));
    }
    check_quota(
        cache.quota,
        &census,
        asset.archive_bytes(),
        None,
        cancelled,
        deadline,
    )
}

pub(super) fn check_commit(
    lease: &CacheLease,
    preparing: &Path,
    bytes: u64,
    record: u64,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<()> {
    let census = scan(
        &lease.directory,
        InventoryLimit::default().get(),
        cancelled,
        deadline,
    )?;
    if census.indexes.len() == InventoryLimit::default().get()
        && !lease
            .index
            .try_exists()
            .map_err(|e| io("inspect cache index capacity", e))?
    {
        return Err(crate::Error::LimitExceeded {
            resource: crate::LimitResource::InventoryEntries,
            limit: InventoryLimit::default().get(),
            context: crate::error::context!("ProgramCache::resolve", Preflight),
        });
    }
    check_quota(
        lease.quota,
        &census,
        bytes
            .checked_add(record)
            .ok_or_else(|| rejected("cache size overflow"))?,
        Some(preparing),
        cancelled,
        deadline,
    )
}

fn is_preparing(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(|s| s.strip_prefix("preparing-"))
        .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

// No recursive removal. Verify every leaf before deleting any, and let
// remove_child reject a concurrent directory substitution or extra entry.
fn remove_known(
    path: &Path,
    retained: Option<(&str, native::FileStamp, native::FileStamp)>,
) -> Result<bool> {
    let parent = native::Directory::walk(
        path.parent()
            .ok_or_else(|| rejected("missing cache parent"))?,
    )
    .map_err(|e| io("pin cache parent", e))?;
    let directory =
        native::Directory::walk(path).map_err(|e| io("pin cache cleanup directory", e))?;
    directory
        .verify()
        .map_err(|e| io("verify cache cleanup directory", e))?;
    let entries = fs::read_dir(path).map_err(|e| io("list cache cleanup directory", e))?;
    let mut leaves = Vec::new();
    for entry in entries.take(4) {
        let entry = entry.map_err(|e| io("inspect cache cleanup entry", e))?;
        let name = entry.file_name();
        let Some(text) = name.to_str() else {
            return Ok(false);
        };
        let allowed = match retained {
            Some((executable, ..)) => text == GENERATION_RECORD || text == executable,
            None => {
                text == "archive.part"
                    || text
                        .strip_prefix(".verysync-sidecar-")
                        .and_then(|s| s.strip_suffix(".tmp"))
                        .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            }
        };
        if !allowed || leaves.len() == 2 {
            return Ok(false);
        }
        let file =
            fs_safe::open_private(&entry.path()).map_err(|e| io("open cache cleanup entry", e))?;
        let stamp = native::observed_file_stamp(&file)
            .map_err(|e| io("identify cache cleanup entry", e))?;
        if let Some((_, program, record)) = retained {
            let expected = if text == GENERATION_RECORD {
                record
            } else {
                program
            };
            if stamp != expected {
                return Ok(false);
            }
        }
        leaves.push((name, stamp.identity));
    }
    if retained.is_some() && leaves.len() != 2 {
        return Ok(false);
    }
    for (name, identity) in leaves {
        directory
            .unlink_checked_in(Path::new(&name), identity)
            .map_err(|e| io("remove cache entry", e))?;
    }
    let leaf = path
        .file_name()
        .ok_or_else(|| rejected("missing cache directory name"))?;
    parent
        .remove_child(Path::new(leaf), directory)
        .map_err(|e| io("remove cache directory", e))?;
    Ok(true)
}

/// Exclusive-use confirmation, inventory limit and retained program references.
#[derive(Debug)]
pub struct CachePruneOptions {
    limit: InventoryLimit,
    references: Vec<CacheProgramReference>,
}
impl CachePruneOptions {
    /// Require exclusive use and at most 256 retained program references.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if exclusive use has not been confirmed. Returns `LimitExceeded`
    /// when input exceeds its size budget.
    pub fn new(
        exclusive_use_confirmed: bool,
        limit: InventoryLimit,
        references: Vec<CacheProgramReference>,
    ) -> Result<Self> {
        if !exclusive_use_confirmed {
            return Err(crate::Error::InvalidInput {
                reason: "cache pruning requires exclusive use",
                issue: crate::InputIssue::Forbidden,
                context: crate::error::context!(
                    "CachePruneOptions::new",
                    Validate,
                    Some("exclusive_use_confirmed")
                ),
            });
        }
        if references.len() > 256 {
            return Err(crate::Error::LimitExceeded {
                resource: crate::LimitResource::InputItems,
                limit: 256,
                context: crate::error::context!(
                    "CachePruneOptions::new",
                    Validate,
                    Some("references")
                ),
            });
        }
        Ok(Self { limit, references })
    }
}

/// Totals for completed cache reclamation.
#[derive(Default, Debug)]
pub struct CachePruneReport {
    pub(crate) removed: usize,
    pub(crate) reclaimed_bytes: u64,
}
impl CachePruneReport {
    /// Number of removed generations.
    pub fn removed(&self) -> usize {
        self.removed
    }
    /// Total bytes reclaimed.
    pub fn reclaimed_bytes(&self) -> u64 {
        self.reclaimed_bytes
    }
}

impl ProgramCache {
    /// Remove eligible retained generations under exclusive use.
    ///
    /// # Errors
    ///
    /// Returns `LocalIo` for filesystem failures. If the locked inventory has
    /// `complete == false` or `indexes_complete == false`, pruning stops before
    /// removal with `LimitExceeded` for `LimitResource::InventoryEntries`.
    pub async fn prune_retained(&self, options: CachePruneOptions) -> Result<CachePruneReport> {
        const ENTRY: crate::ErrorLocation =
            crate::ErrorLocation::new("ProgramCache::prune_retained", None);
        crate::error::request_scope(&ENTRY, async move {
            crate::error::require_runtime(crate::ErrorContext::new(
                &ENTRY,
                crate::ErrorStage::Preflight,
            ))?;
            let root = self.root.clone();
            let deadline = Instant::now()
                .checked_add(self.timeout)
                .ok_or_else(|| rejected("invalid cache prune deadline"))?;
            let cancelled = Arc::new(AtomicBool::new(false));
            let _cancel = Cancel(cancelled.clone());
            let marker = root.join(PROGRAM_CACHE_MARKER);
            let lock = crate::internal::worker_pool::admit(deadline.into(), move || {
                let result = super::super::blocking_work(&ENTRY, || {
                    let file = native::open_private(&marker.join("root.lock"), true)
                        .map_err(|error| io("open existing cache prune lock", error))?;
                    super::lock_file(file, false)
                })();
                Ok(match result {
                    Ok(None) => super::Admission::BusyLock,
                    result => super::Admission::Acquired(result),
                })
            })
            .await
            .map_err(super::worker_error)?
            .map_err(|e| io("admit cache prune", e))??;
            owner(&ENTRY, deadline, move || {
                let _lock = lock;
                let inventory = observe(
                    &root,
                    &options.references,
                    options.limit.get(),
                    &cancelled,
                    deadline,
                )?;
                if !inventory.complete || !inventory.indexes_complete {
                    return Err(crate::Error::LimitExceeded {
                        resource: crate::LimitResource::InventoryEntries,
                        limit: options.limit.get(),
                        context: crate::error::context!("ProgramCache::prune_retained", Preflight),
                    });
                }
                let mut report = CachePruneReport::default();
                for entry in inventory.generations {
                    check(&cancelled, deadline)?;
                    if entry.role != CacheGenerationRole::Retained
                        || entry.observed_running
                        || entry.rollback_retained
                    {
                        continue;
                    }
                    let Some(bytes) = entry.logical_bytes else {
                        continue;
                    };
                    let Some((program, provenance)) = entry.measured else {
                        continue;
                    };
                    let Some((record, stamp)) =
                        read_record(&entry.directory.join(GENERATION_RECORD))?
                    else {
                        continue;
                    };
                    let Some(name) = record.selection.executable_name.as_deref() else {
                        continue;
                    };
                    if stamp == provenance
                        && remove_known(&entry.directory, Some((name, program, provenance)))?
                    {
                        report.removed += 1;
                        report.reclaimed_bytes += bytes;
                    }
                }
                Ok(report)
            })
            .await
        })
        .await
    }
}
