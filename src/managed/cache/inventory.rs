//! Read-only census of immutable executable cache generations.

use super::{
    check, io, native, owner, rejected, valid_generation, CachedProgram, Cancel, Index,
    ProgramCache, GENERATION_RECORD, MAX_PROGRAM, PROGRAM_CACHE_MARKER,
};
use crate::{ManagedInstance, Result};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt, fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{atomic::AtomicBool, Arc},
    time::Instant,
};

/// Positive use evidence that an application can supply to a read-only inventory.
#[derive(Clone)]
pub struct CacheProgramReference {
    path: PathBuf,
    sha256: [u8; 32],
    running: bool,
}

impl CacheProgramReference {
    /// Capture the program identity from an active managed owner, if it has no exit report.
    /// This observation can become stale after it is taken.
    pub fn running(instance: &ManagedInstance) -> Option<Self> {
        instance.exit_snapshot().is_none().then(|| Self {
            path: instance.selected_program().path().to_owned(),
            sha256: instance.program_info().sha256,
            running: true,
        })
    }

    /// Mark an exact previously verified cache program as a caller-retained rollback option.
    pub fn rollback(program: &CachedProgram) -> Self {
        Self {
            path: program.program.path().to_owned(),
            sha256: program
                .program
                .expected_sha256
                .expect("a cache result always pins the digest"),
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
    /// Whether the directory scan reached the caller's entry limit.
    pub complete: bool,
}

impl ProgramCache {
    /// Inspect existing cache generations only. This never downloads, starts a
    /// program, creates a lock/index, or removes old files.
    ///
    /// The entry limit applies to the marker directory scan. Running and rollback
    /// flags require affirmative evidence. A missing flag may include a persistent
    /// core whose original owner has exited or whose use you cannot observe.
    pub async fn inventory(
        &self,
        references: Vec<CacheProgramReference>,
        max_entries: usize,
    ) -> Result<CacheInventory> {
        if !(1..=1024).contains(&max_entries) || references.len() > 256 {
            return Err(rejected(
                "cache inventory entry or reference limit is invalid",
            ));
        }
        let root = self.root.clone();
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or_else(|| rejected("invalid cache inventory deadline"))?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let _cancel = Cancel(cancelled.clone());
        owner(move || observe(&root, &references, max_entries, &cancelled, deadline)).await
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
    let entries = fs::read_dir(&marker).map_err(|error| io("list cache generations", error))?;
    let mut indexes = BTreeMap::new();
    let mut directories = Vec::new();
    let mut complete = true;
    for (number, entry) in entries.enumerate() {
        check(cancelled, deadline)?;
        if number == max_entries {
            complete = false;
            break;
        }
        let entry = entry.map_err(|error| io("inspect a cache inventory entry", error))?;
        let kind = entry
            .file_type()
            .map_err(|error| io("read cache inventory entry type", error))?;
        if kind.is_dir() || kind.is_symlink() {
            directories.push(entry.path());
        } else if kind.is_file() && entry.path().extension().is_some_and(|x| x == "json") {
            if let Some(index) = read_record(&entry.path()) {
                let filename = format!(
                    "{}.json",
                    index.selection.key(index.schema).expect("validated record")
                );
                if entry.file_name() == std::ffi::OsStr::new(&filename) {
                    indexes.insert(index.generation.clone(), index);
                }
            }
        }
    }
    directories.sort_unstable();
    let mut generations = Vec::new();
    for directory in directories {
        check(cancelled, deadline)?;
        let current = directory
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| indexes.get(name));
        generations.push(generation(
            directory, current, references, cancelled, deadline,
        )?);
    }
    let known_generation_bytes = generations
        .iter()
        .filter_map(|entry| entry.logical_bytes)
        .fold(0u64, u64::saturating_add);
    Ok(CacheInventory {
        generations,
        known_generation_bytes,
        complete,
    })
}

fn read_record(path: &Path) -> Option<Index> {
    let file = native::open_private(path, true).ok()?;
    let mut bytes = Vec::new();
    file.take(16 * 1024 + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() > 16 * 1024 {
        return None;
    }
    let index: Index = serde_json::from_slice(&bytes).ok()?;
    (index.selection.key(index.schema).is_some()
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
    .then_some(index)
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
        role: CacheGenerationRole::Unknown,
        version: None,
        executable_sha256: None,
        logical_bytes: None,
        observed_running: false,
        rollback_retained: false,
    };
    let Ok(_directory) = native::retain_private_directory(&result.directory) else {
        return Ok(result);
    };
    let provenance_path = result.directory.join(GENERATION_RECORD);
    let retained = read_record(&provenance_path);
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
    let Ok(mut file) = native::open_private(&executable, true) else {
        return Ok(result);
    };
    let Ok(stamp) = native::observed_file_stamp(&file) else {
        return Ok(result);
    };
    if stamp.bytes == 0 || stamp.bytes > MAX_PROGRAM || stamp.links != 1 {
        return Ok(result);
    }
    let mut digest = Sha256::new();
    let mut left = stamp.bytes;
    let mut buffer = [0; 64 * 1024];
    while left != 0 {
        check(cancelled, deadline)?;
        let next = left.min(buffer.len() as u64) as usize;
        if file.read_exact(&mut buffer[..next]).is_err() {
            return Ok(result);
        }
        left -= next as u64;
        digest.update(&buffer[..next]);
    }
    if native::observed_file_stamp(&file).ok() != Some(stamp) {
        return Ok(result);
    }
    let digest: [u8; 32] = digest.finalize().into();
    result.executable_sha256 = Some(digest);
    let provenance_size = native::open_private(&provenance_path, true)
        .ok()
        .and_then(|file| file.metadata().ok())
        .map_or(0, |meta| meta.len());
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
    } else if let Some(index) = retained.as_ref().filter(matches) {
        result.role = CacheGenerationRole::Retained;
        result.version = Some(index.selection.version.clone());
    }
    let actual_path = fs::canonicalize(executable).ok();
    for reference in references.iter().filter(|entry| entry.sha256 == digest) {
        if actual_path.is_some() && fs::canonicalize(&reference.path).ok() == actual_path {
            result.observed_running |= reference.running;
            result.rollback_retained |= !reference.running;
        }
    }
    Ok(result)
}
