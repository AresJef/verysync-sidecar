//! Immutable program generations with a cross-process preparation lock and atomic index.

use super::{native, PROGRAM_CACHE_MARKER};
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
use tokio::sync::oneshot;
use url::Url;

mod inventory;
pub use inventory::{CacheGeneration, CacheGenerationRole, CacheInventory, CacheProgramReference};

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

/// Explicit cache root. Construction performs no filesystem, network or engine I/O.
/// Existing nonempty unmarked caller directories are never adopted. Old immutable generations
/// are retained, including programs used by a persistent core after its caller exits.
#[derive(Clone)]
pub struct ProgramCache {
    root: PathBuf,
    source: Option<Url>,
    fallbacks: Vec<Url>,
    timeout: Duration,
}
impl std::fmt::Debug for ProgramCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProgramCache")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}
impl ProgramCache {
    /// Select verified fallback mirrors for permitted cache misses.
    pub fn fallback_sources(mut self, sources: impl IntoIterator<Item = Url>) -> Result<Self> {
        self.fallbacks = sources.into_iter().collect();
        for url in &self.fallbacks {
            crate::internal::http::validate_source(url)?;
        }
        Ok(self)
    }

    /// Select a new, empty private, or already library-marked absolute root.
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        if !root.is_absolute()
            || root.file_name().is_none()
            || root
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
            || root.as_os_str().as_encoded_bytes().contains(&0)
        {
            return Err(rejected(
                "cache root must be an absolute native directory without dot components or NUL",
            ));
        }
        Ok(Self {
            root,
            source: None,
            fallbacks: Vec::new(),
            timeout: Duration::from_secs(300),
        })
    }
    /// Bound lock waiting, validation, optional transfer and index commit together.
    pub fn timeout(mut self, timeout: Duration) -> Result<Self> {
        if timeout.is_zero() || Instant::now().checked_add(timeout).is_none() {
            return Err(rejected("cache deadline must be finite and nonzero"));
        }
        self.timeout = timeout;
        Ok(self)
    }
    /// Explicit mirror for the selected asset, retaining its fixed archive SHA/size.
    /// Uses the same HTTPS/literal-loopback and credential restrictions as preparation.
    pub fn source_url(mut self, source: Url) -> Result<Self> {
        crate::internal::http::validate_source(&source)?;
        self.source = Some(source);
        Ok(self)
    }
    /// Resolve and rehash an exact fixed asset; no latest-version fallback or engine execution.
    /// Cancelling this future requests cleanup; a commit racing cancellation can leave
    /// a complete verified cache entry, which a later offline resolve can reconcile.
    pub async fn resolve(
        &self,
        asset: OfficialProgram,
        policy: CachePolicy,
    ) -> Result<CachedProgram> {
        tokio::runtime::Handle::try_current()
            .map_err(|_| rejected("cache resolution requires Tokio I/O and timers"))?;
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or_else(|| rejected("invalid cache deadline"))?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let _cancel = Cancel(cancelled.clone());
        let cache = self.clone();
        tokio::time::timeout(self.timeout, async move {
            let lookup_asset = asset.clone();
            let lookup_cancel = cancelled.clone();
            let lookup =
                owner(move || lookup(&cache.root, &lookup_asset, policy, lookup_cancel, deadline))
                    .await?;
            let lease = match lookup {
                Lookup::Hit(program) => return Ok(*program),
                Lookup::Prepare(lease) => lease,
            };
            check(&cancelled, deadline)?;
            let generation = format!("generation-{}", random_id()?);
            let destination = lease.directory.join(&generation);
            let mut options = DownloadOptions::new(asset.clone(), &destination)?
                .fallback_sources(self.fallbacks.clone())?
                .cache_lease(lease.clone());
            if let Some(source) = &self.source {
                options = options.source_url(source.clone())?;
            }
            let remaining = remaining_until(deadline.into(), RESOLVE)?;
            let prepared = options.timeout(remaining)?.prepare().await?;
            owner(move || commit(lease, generation, prepared, &cancelled, deadline)).await
        })
        .await
        .map_err(|_| Error::Timeout { operation: RESOLVE })?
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
    directory: PathBuf,
    index: PathBuf,
    _root_handle: File,
    _directory_handle: File,
}
enum Lookup {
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
    root: &Path,
    asset: &OfficialProgram,
    policy: CachePolicy,
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<Lookup> {
    check(&cancelled, deadline)?;
    let marker = root.join(PROGRAM_CACHE_MARKER);
    let created = match fs::symlink_metadata(root) {
        Ok(metadata) => {
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(rejected("cache root is not a regular directory"));
            }
            false
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && policy == CachePolicy::Offline => {
            return Err(Error::CacheMiss)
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
    let root_handle = native::retain_private_directory(root)
        .map_err(|_| rejected("cache root must be private and belong to the current user"))?;
    if !marker.exists() {
        if policy == CachePolicy::Offline {
            return Err(Error::CacheMiss);
        }
        if !created
            && fs::read_dir(root)
                .map_err(|e| io("inspect unmarked cache admission", e))?
                .next()
                .is_some()
            && !marker.exists()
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
    let directory_handle = native::retain_private_directory(&marker)
        .map_err(|_| rejected("cache marker must be a private regular directory"))?;
    let key = Selection::new(asset).key(2).expect("complete selection");
    let index = marker.join(format!("{key}.json"));
    let lock = marker.join(format!("{key}.lock"));
    let file = match lock_slot(&lock, policy, &cancelled, deadline) {
        Ok(file) => file,
        Err(Error::CacheMiss) => {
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
        Err(Error::CacheMiss) => legacy_hit(&lease.directory, asset, &cancelled, deadline),
        Err(error) => Err(error),
    };
    match result {
        Err(Error::CacheMiss | Error::CacheCorrupt { .. })
            if policy == CachePolicy::DownloadMissing =>
        {
            Ok(Lookup::Prepare(lease))
        }
        other => other,
    }
}
fn lock_slot(
    lock: &Path,
    policy: CachePolicy,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<fs_safe::LockedFile> {
    let file = native::open_private(lock, policy == CachePolicy::Offline).map_err(|e| {
        if policy == CachePolicy::Offline && e.kind() == std::io::ErrorKind::NotFound {
            Error::CacheMiss
        } else {
            io("open cache preparation lock", e)
        }
    })?;
    loop {
        check(cancelled, deadline)?;
        match fs_safe::try_lock_exclusive(&file) {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(io("lock cache preparation", e.into())),
        }
    }
    Ok(fs_safe::LockedFile::from_locked(file))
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
        return Err(Error::CacheMiss);
    }
    let key = hex(&asset.archive_sha256());
    let _lock = lock_slot(
        &directory.join(format!("{key}.lock")),
        CachePolicy::Offline,
        cancelled,
        deadline,
    )?;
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
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Error::CacheMiss),
        Err(_) => return Err(corrupt("index is not a private regular file")),
    };
    let mut bytes = Vec::new();
    file.take(16 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| corrupt("cannot read index"))?;
    if bytes.len() > 16 * 1024 {
        return Err(corrupt("index exceeds its size bound"));
    }
    let index: Index =
        serde_json::from_slice(&bytes).map_err(|_| corrupt("invalid index schema"))?;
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
        .map_err(|_| corrupt("generation directory is not private and regular"))?;
    let path = directory.join(asset.executable_name());
    let mut file = native::open_private(&path, true)
        .map_err(|_| corrupt("cached executable is not private and regular"))?;
    let metadata = file
        .metadata()
        .map_err(|_| corrupt("cannot inspect cached executable"))?;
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
            .map_err(|_| corrupt("cannot read cached executable"))?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
    }
    if <[u8; 32]>::from(digest.finalize()) != index.executable_sha256 {
        return Err(corrupt("cached executable SHA-256 changed"));
    }
    Ok(CachedProgram {
        program: LocalProgram::new(path)?.expected_sha256(index.executable_sha256),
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
    let data =
        serde_json::to_vec(&index).map_err(|_| corrupt("cannot serialize fixed cache index"))?;
    // Keep provenance when the current index moves to a later generation.
    // The prepared generation remains disposable if either write fails.
    prepared
        .persist_cache_provenance(GENERATION_RECORD, &data)
        .map_err(|e| io("persist immutable cache provenance", e))?;
    let index_stage = fs_safe::PrivateStage::write(&lease.index, &data)
        .map_err(|e| io("stage complete cache index", e))?;
    check(cancelled, deadline)?;
    prepared
        .replace_in_cache_parent(index_stage, &lease.index)
        .map_err(|e| io("commit complete cache index", e))?;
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
    fs_safe::nonce().map_err(|_| rejected("native randomness unavailable"))
}
fn rejected(reason: &'static str) -> Error {
    Error::CacheRejected { reason }
}
fn corrupt(reason: &'static str) -> Error {
    Error::CacheCorrupt { reason }
}
fn io(operation: &'static str, source: std::io::Error) -> Error {
    Error::LocalIo { operation, source }
}
fn check(cancelled: &AtomicBool, deadline: Instant) -> Result<()> {
    if cancelled.load(Ordering::Acquire) {
        return Err(rejected("cache resolution was cancelled"));
    }
    if Instant::now() >= deadline {
        return Err(Error::Timeout { operation: RESOLVE });
    }
    Ok(())
}
async fn owner<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let (tx, rx) = oneshot::channel();
    std::thread::Builder::new()
        .name("verysync-cache".into())
        .spawn(move || {
            let _ = tx.send(operation());
        })
        .map_err(|e| io("start cache file owner", e))?;
    rx.await
        .map_err(|_| rejected("cache owner ended without a result"))?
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
            &root,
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
        let spec = PinnedProgramSpec {
            version: "v2.33.2".into(),
            target: ProgramTarget::new(
                ProgramOs::Linux,
                ProgramArchitecture::Amd64,
                BuildVariant::Standard,
            ),
            url: "https://example.invalid/A.zip".parse().unwrap(),
            archive_bytes: bytes.len() as u64,
            archive_sha256: hex(&Sha256::digest(&bytes)),
            format: ArchiveFormat::Zip,
            executable_name: "verysync".into(),
            binary_sha256: None,
        };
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
            spec.url = "https://example.invalid/B.zip".parse().unwrap();
            let b = OfficialProgram::from_pinned_manifest(spec).unwrap();
            let listener = crate::internal::test_net::bind_loopback_excluding_default_async()
                .await
                .unwrap();
            let source = format!("http://{}/archive", listener.local_addr().unwrap());
            let cache = ProgramCache::new(temp.path().join("cache"))
                .unwrap()
                .source_url(source.parse().unwrap())
                .unwrap();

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
            assert_eq!(first.await.unwrap().status(), CacheStatus::Downloaded);
            if cancel {
                drop(pending);
                drop(paused);
                // Reacquiring the slot waits for the cancelled worker to release its lease.
                assert!(matches!(
                    cache.resolve(b, CachePolicy::Offline).await,
                    Err(Error::CacheMiss)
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
                let redirected = ProgramCache::new(&junction).unwrap();
                assert!(matches!(
                    redirected.resolve(a.clone(), CachePolicy::Offline).await,
                    Err(Error::CacheRejected { .. })
                ));
                fs::remove_dir(junction).unwrap();
            }
            let hit = cache.resolve(a, CachePolicy::Offline).await.unwrap();
            assert_eq!(fs::read(hit.program().path()).unwrap()[63], b'A');
            let inventory = cache.inventory(Vec::new(), 32).await.unwrap();
            assert_eq!(inventory.generations.len(), if cancel { 1 } else { 2 });
        }
    }

    #[tokio::test]
    async fn same_container_different_members_have_independent_verified_slots() {
        let temp = tempfile::tempdir().unwrap();
        let input = temp.path().join("input");
        let (bytes, mut spec) = two_member_archive(&input);
        let a = OfficialProgram::from_pinned_manifest(spec.clone()).unwrap();
        spec.url = "https://example.invalid/B.zip".parse().unwrap();
        let b = OfficialProgram::from_pinned_manifest(spec.clone()).unwrap();
        let direct =
            DownloadOptions::from_local_archive(b.clone(), input, temp.path().join("direct"))
                .unwrap()
                .prepare()
                .await
                .unwrap();
        assert_eq!(fs::read(direct.program().path()).unwrap()[63], b'B');
        let listener = crate::internal::test_net::bind_loopback_excluding_default_async()
            .await
            .unwrap();
        let cache = ProgramCache::new(temp.path().join("cache"))
            .unwrap()
            .source_url(
                format!("http://{}/archive", listener.local_addr().unwrap())
                    .parse()
                    .unwrap(),
            )
            .unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                respond(request(&listener).await, &bytes).await;
            }
        });
        for (asset, marker) in [(&a, b'A'), (&b, b'B')] {
            assert!(matches!(
                cache.resolve(asset.clone(), CachePolicy::Offline).await,
                Err(Error::CacheMiss)
            ));
            let hit = cache
                .resolve(asset.clone(), CachePolicy::DownloadMissing)
                .await
                .unwrap();
            assert_eq!(hit.status(), CacheStatus::Downloaded);
            assert_eq!(fs::read(hit.program().path()).unwrap()[63], marker);
        }
        server.await.unwrap();
        spec.url = "https://mirror-2.invalid/other/prefix/A.zip"
            .parse()
            .unwrap();
        let mirror = OfficialProgram::from_pinned_manifest(spec.clone()).unwrap();
        for (asset, marker) in [(a, b'A'), (b, b'B'), (mirror, b'A')] {
            let hit = cache.resolve(asset, CachePolicy::Offline).await.unwrap();
            assert_eq!(hit.status(), CacheStatus::VerifiedHit);
            assert_eq!(fs::read(hit.program().path()).unwrap()[63], marker);
        }
        let inventory = cache.inventory(Vec::new(), 32).await.unwrap();
        assert_eq!(inventory.generations.len(), 2);
        assert!(inventory
            .generations
            .iter()
            .all(|generation| generation.role == CacheGenerationRole::Current));
        let mut short = spec.clone();
        short.archive_bytes = 1;
        assert!(matches!(
            cache
                .resolve(
                    OfficialProgram::from_pinned_manifest(short).unwrap(),
                    CachePolicy::Offline
                )
                .await,
            Err(Error::CacheMiss)
        ));
        spec.binary_sha256 = Some("00".repeat(32));
        assert!(matches!(
            cache
                .resolve(
                    OfficialProgram::from_pinned_manifest(spec).unwrap(),
                    CachePolicy::Offline
                )
                .await,
            Err(Error::CacheCorrupt { .. })
        ));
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
        let cache = ProgramCache::new(root).unwrap();
        assert_eq!(
            cache
                .resolve(asset.clone(), CachePolicy::Offline)
                .await
                .unwrap()
                .status(),
            CacheStatus::VerifiedHit
        );
        let custom = OfficialProgram::from_pinned_manifest(PinnedProgramSpec {
            version: asset.version().as_str().into(),
            target: asset.target(),
            url: asset.download_url().clone(),
            archive_bytes: asset.archive_bytes(),
            archive_sha256: key,
            format: asset.archive_format(),
            executable_name: asset.executable_name().into(),
            binary_sha256: None,
        })
        .unwrap();
        assert!(matches!(
            cache.resolve(custom, CachePolicy::Offline).await,
            Err(Error::CacheMiss)
        ));
        let slot = Selection::new(&asset).key(2).unwrap();
        native::create_private(&marker.join(format!("{slot}.lock"))).unwrap();
        native::create_private(&marker.join(format!("{slot}.json"))).unwrap();
        assert!(matches!(
            cache.resolve(asset, CachePolicy::Offline).await,
            Err(Error::CacheCorrupt { .. })
        ));
    }
}

#[cfg(test)]
#[test]
fn expired_cache_budget_is_distinct_from_zero_download_input() {
    let expired = Instant::now();
    assert!(matches!(
        remaining_until(expired.into(), RESOLVE),
        Err(Error::Timeout { operation: RESOLVE })
    ));
    let root = tempfile::tempdir().unwrap();
    let asset = crate::official_programs().unwrap().remove(0);
    let options = DownloadOptions::new(asset, root.path().join("program")).unwrap();
    assert!(matches!(
        options.timeout(Duration::ZERO),
        Err(Error::DownloadRejected { .. })
    ));
}
