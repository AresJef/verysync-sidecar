//! Fixed archive cache effects, actual running-program preservation and native callers.
#[path = "common/setting_dat.rs"]
pub mod setting_dat;
#[path = "common/net.rs"]
pub mod test_net;
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinHandle,
};
use verysync_sidecar::{
    managed::CacheGenerationRole, managed::CachePolicy, managed::CacheProgramReference,
    managed::CacheStatus, releases::official_programs, releases::BuildVariant,
    releases::ProgramArchitecture, releases::ProgramOs, Error, ManagedInstance, ManagedOptions,
    ManagementEndpoint, OfficialProgram, ProgramCache,
};
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn fixture() -> TestResult<(OfficialProgram, Arc<Vec<u8>>)> {
    let os = match std::env::consts::OS {
        "macos" => ProgramOs::MacOs,
        "windows" => ProgramOs::Windows,
        "linux" => ProgramOs::Linux,
        _ => return Err("native fixture required".into()),
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => ProgramArchitecture::Amd64,
        "aarch64" => ProgramArchitecture::Arm64,
        _ => return Err("native fixture architecture required".into()),
    };
    let asset = official_programs()?
        .into_iter()
        .find(|a| {
            a.target().os() == os
                && a.target().architecture() == arch
                && a.target().variant() == BuildVariant::Standard
        })
        .ok_or("exact native archive required")?;
    let path = PathBuf::from(
        std::env::var_os("VERYSYNC_TEST_ARCHIVE")
            .ok_or("explicit verified private archive required")?,
    );
    assert!(std::fs::metadata(&path)?.len() <= 32 * 1024 * 1024);
    let bytes = std::fs::read(path)?;
    assert_eq!(bytes.len() as u64, asset.archive_bytes());
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(&bytes)),
        asset.archive_sha256()
    );
    Ok((asset, Arc::new(bytes)))
}
struct Mirror {
    url: url::Url,
    requests: Arc<AtomicUsize>,
    stall_next: Arc<AtomicBool>,
    task: JoinHandle<()>,
    release: Arc<tokio::sync::Notify>,
}
impl Drop for Mirror {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Mirror {
    async fn new(data: Arc<Vec<u8>>) -> TestResult<Self> {
        let listener = crate::test_net::bind_loopback_excluding_default_async().await?;
        let url = format!("http://{}/fixed", listener.local_addr()?).parse()?;
        let requests = Arc::new(AtomicUsize::new(0));
        let stall_next = Arc::new(AtomicBool::new(false));
        let release = Arc::new(tokio::sync::Notify::new());
        let release_child = release.clone();
        let count = requests.clone();
        let stall = stall_next.clone();
        let task = tokio::spawn(async move {
            let mut children = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    connection = listener.accept() => {
                        let Ok((mut stream, _)) = connection else { break; };
                        let data = data.clone(); let count = count.clone(); let stall = stall.clone(); let release = release_child.clone();
                        children.spawn(async move {
                            let mut request = Vec::new(); let mut buffer = [0; 1024];
                            while request.len() <= 4096 && !request.windows(4).any(|w| w == b"\r\n\r\n") {
                                let Ok(n) = stream.read(&mut buffer).await else { return; };
                                if n == 0 { return; } request.extend_from_slice(&buffer[..n]);
                            }
                            count.fetch_add(1, Ordering::SeqCst);
                            let stall_this = stall.swap(false, Ordering::SeqCst);
                            if stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",data.len()).as_bytes()).await.is_err() { return; }
                            for (index, chunk) in data.chunks(64 * 1024).enumerate() {
                                if stream.write_all(chunk).await.is_err() { return; }
                                if stall_this && index == 0 {
                                    let mut closed = [0; 1];
                                    tokio::select! {
                                        _ = release.notified() => {},
                                        _ = stream.read(&mut closed) => return,
                                    }
                                }
                            }
                        });
                    }
                    _ = children.join_next(), if !children.is_empty() => {},
                }
            }
        });
        Ok(Self {
            url,
            requests,
            stall_next,
            task,
            release,
        })
    }
}

struct OwnedCaller(std::process::Child);
impl Drop for OwnedCaller {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
impl OwnedCaller {
    async fn output(&mut self) -> TestResult<serde_json::Value> {
        use std::io::Read;
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(status) = self.0.try_wait()? {
                break status;
            }
            if std::time::Instant::now() > deadline {
                return Err("private cache example did not finish".into());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        let mut output = Vec::new();
        self.0
            .stdout
            .take()
            .ok_or("private example stdout missing")?
            .take(8193)
            .read_to_end(&mut output)?;
        assert!(output.len() <= 8192);
        assert!(status.success(), "cache example exit {status}");
        Ok(serde_json::from_slice(&output)?)
    }
}

#[tokio::test]
async fn independent_compiled_callers_share_the_actual_cross_process_preparation_lock() -> TestResult
{
    let (asset, bytes) = fixture()?;
    let mirror = Mirror::new(bytes).await?;
    mirror.stall_next.store(true, Ordering::SeqCst);
    let root = tempfile::Builder::new()
        .prefix("vsc-callers-")
        .tempdir()?
        .keep();
    let cache_root = root.join("cache");
    let examples = PathBuf::from(
        std::env::var_os("VERYSYNC_TEST_EXAMPLE_DIR")
            .ok_or("explicit compiled example directory required")?,
    );
    let executable = examples.join(if cfg!(windows) {
        "cache_program.exe"
    } else {
        "cache_program"
    });
    let mut callers = Vec::new();
    for _ in 0..2 {
        callers.push(OwnedCaller(
            std::process::Command::new(&executable)
                .arg(asset.target().id())
                .arg(&cache_root)
                .arg(mirror.url.as_str())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()?,
        ));
    }
    actual_partial(&cache_root).await;
    mirror.release.notify_one();
    let first = callers[0].output().await?;
    let second = callers[1].output().await?;
    assert_ne!(first["downloaded"], second["downloaded"]);
    assert_eq!(first["program"], second["program"]);
    assert_eq!(mirror.requests.load(Ordering::SeqCst), 1);
    assert_eq!(generation_count(&cache_root), 1);
    println!(
        "public compiled cache example evidence: {}",
        serde_json::json!({"two_native_callers_executed":true,"both_actual_zero_exit":true,"actual_partial_transfer_observed":true,"one_transfer_across_processes":true,"one_download_one_verified_hit":true,"same_immutable_program_path":true,"one_complete_generation":true})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}
fn generation_count(root: &Path) -> usize {
    std::fs::read_dir(root.join(".verysync-sidecar-cache-v1"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("generation-"))
        .count()
}
async fn actual_partial(root: &Path) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(entries) = std::fs::read_dir(root.join(".verysync-sidecar-cache-v1")) {
                if entries.filter_map(Result::ok).any(|e| {
                    std::fs::metadata(e.path().join("archive.part")).is_ok_and(|m| m.len() > 0)
                }) {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("observe actual cache download bytes");
}

#[tokio::test]
async fn shared_preparation_offline_hit_and_corrupt_index_repair_preserve_a_running_program(
) -> TestResult {
    let (asset, bytes) = fixture()?;
    let mirror = Mirror::new(bytes).await?;
    let root = tempfile::Builder::new()
        .prefix("vsc 中文 spaces-")
        .tempdir()?
        .keep();
    let cache_root = root.join("private cache");
    let cache =
        ProgramCache::new(verysync_sidecar::LocalAbsolutePath::parse(&cache_root).unwrap())?
            .source_url(
                verysync_sidecar::releases::DownloadSourceUrl::parse(mirror.url.clone().as_str())
                    .unwrap(),
            );
    let (first, second) = tokio::join!(
        cache.resolve(asset.clone(), CachePolicy::DownloadMissing),
        cache.resolve(asset.clone(), CachePolicy::DownloadMissing)
    );
    let first = first?;
    let second = second?;
    assert_ne!(first.status(), second.status());
    assert_eq!(first.program().path(), second.program().path());
    assert_eq!(mirror.requests.load(Ordering::SeqCst), 1);
    assert_eq!(generation_count(&cache_root), 1);
    let offline = cache.resolve(asset.clone(), CachePolicy::Offline).await?;
    assert_eq!(offline.status(), CacheStatus::VerifiedHit);
    assert_eq!(offline.program().path(), first.program().path());
    assert_eq!(mirror.requests.load(Ordering::SeqCst), 1);
    let state = root.join("private state");
    #[cfg(unix)]
    let endpoint = ManagementEndpoint::unix_socket(
        verysync_sidecar::LocalAbsolutePath::parse(state.join("gui.sock")).unwrap(),
    )?;
    #[cfg(windows)]
    let endpoint = {
        let listener = crate::test_net::bind_loopback_excluding_default()?;
        ManagementEndpoint::http(&format!("http://{}/", listener.local_addr()?))?
    };
    let mut instance = ManagedInstance::start(
        ManagedOptions::new(
            first.program().clone(),
            verysync_sidecar::LocalAbsolutePath::parse(&state).unwrap(),
            crate::test_net::managed_bind_target(&state, &endpoint)?,
        )?
        .startup_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap()),
    )
    .await?;
    let old_digest = instance.program_info().sha256;
    let index_path = std::fs::read_dir(cache_root.join(".verysync-sidecar-cache-v1"))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "json"))
        .ok_or("complete cache index missing")?;
    let mut index: serde_json::Value = serde_json::from_slice(&std::fs::read(&index_path)?)?;
    index["executable_sha256"][0] = serde_json::json!((old_digest[0] ^ 1) as u64);
    std::fs::write(&index_path, serde_json::to_vec(&index)?)?;
    assert!(matches!(
        cache.resolve(asset.clone(), CachePolicy::Offline).await,
        Err(Error::InvalidArtifact { .. })
    ));
    assert_eq!(mirror.requests.load(Ordering::SeqCst), 1);
    let repaired = cache.resolve(asset, CachePolicy::DownloadMissing).await?;
    assert_eq!(repaired.status(), CacheStatus::Downloaded);
    assert_ne!(first.program().path(), repaired.program().path());
    assert_eq!(mirror.requests.load(Ordering::SeqCst), 2);
    assert_eq!(generation_count(&cache_root), 2);
    let unknown = cache_root
        .join(".verysync-sidecar-cache-v1")
        .join("external-placeholder");
    std::fs::create_dir(&unknown)?;
    let sentinel = unknown.join("private-data");
    std::fs::write(&sentinel, b"preserve the unknown caller file")?;
    let prior_index = std::fs::read(&index_path)?;
    let prior_old = std::fs::read(first.program().path())?;
    let prior_current = std::fs::read(repaired.program().path())?;
    let prior_names = std::fs::read_dir(cache_root.join(".verysync-sidecar-cache-v1"))?
        .collect::<std::io::Result<Vec<_>>>()?
        .len();
    let reference = CacheProgramReference::running(&instance).expect("live owned reference");
    let inventory = cache
        .inventory(
            vec![reference, CacheProgramReference::rollback(&first)],
            verysync_sidecar::managed::InventoryLimit::new(64)?,
        )
        .await?;
    assert!(inventory.complete);
    assert_eq!(inventory.generations.len(), 3);
    let current = inventory
        .generations
        .iter()
        .find(|g| g.role == CacheGenerationRole::Current)
        .expect("current index and bytes matched");
    assert_eq!(
        current.directory(),
        repaired.program().path().parent().unwrap()
    );
    assert_eq!(current.version.as_deref(), Some("v2.33.2"));
    assert_eq!(
        current.executable_sha256,
        Some(Sha256::digest(&prior_current).into())
    );
    assert!(current.logical_bytes.unwrap() > prior_current.len() as u64);
    let retained = inventory
        .generations
        .iter()
        .find(|g| g.role == CacheGenerationRole::Retained)
        .expect("retained generation provenance");
    assert_eq!(
        retained.directory(),
        first.program().path().parent().unwrap()
    );
    assert_eq!(
        retained.executable_sha256,
        Some(Sha256::digest(&prior_old).into())
    );
    assert!(retained.observed_running && retained.rollback_retained);
    assert_eq!(retained.version.as_deref(), Some("v2.33.2"));
    let external = inventory
        .generations
        .iter()
        .find(|g| g.role == CacheGenerationRole::Unknown)
        .expect("unknown caller directory was retained");
    assert_eq!(external.directory(), unknown);
    assert_eq!(external.logical_bytes, None);
    let unobserved = cache
        .inventory(
            Vec::new(),
            verysync_sidecar::managed::InventoryLimit::new(64)?,
        )
        .await?;
    assert!(unobserved
        .generations
        .iter()
        .all(|g| !g.observed_running && !g.rollback_retained));
    assert_eq!(std::fs::read(&index_path)?, prior_index);
    assert_eq!(std::fs::read(first.program().path())?, prior_old);
    assert_eq!(std::fs::read(repaired.program().path())?, prior_current);
    assert_eq!(
        std::fs::read(sentinel)?,
        b"preserve the unknown caller file"
    );
    assert_eq!(
        std::fs::read_dir(cache_root.join(".verysync-sidecar-cache-v1"))?
            .collect::<std::io::Result<Vec<_>>>()?
            .len(),
        prior_names
    );
    println!("cache read-only current=1 retained=1 running=1 rollback=1 unknown=1 known_bytes={} cache_writes=0",
             inventory.known_generation_bytes);
    let old_program = first.program().path().to_owned();
    let runtime_thread = std::thread::current().id();
    let (observed_digest, hashing_thread) =
        tokio::task::spawn_blocking(move || -> TestResult<_> {
            use std::io::Read;
            let mut file = std::fs::File::open(old_program)?;
            let mut digest = Sha256::new();
            let mut buffer = [0; 64 * 1024];
            loop {
                let n = file.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                digest.update(&buffer[..n]);
            }
            Ok((
                <[u8; 32]>::from(digest.finalize()),
                std::thread::current().id(),
            ))
        })
        .await??;
    assert_ne!(runtime_thread, hashing_thread);
    assert_eq!(observed_digest, old_digest);
    if let Err(error) = instance.client().system_status().await {
        use std::error::Error as _;
        let mut native_errors = Vec::new();
        let mut cause = error.source();
        for _ in 0..8 {
            let Some(current) = cause else {
                break;
            };
            if let Some(io) = current.downcast_ref::<std::io::Error>() {
                native_errors.push(
                    serde_json::json!({"kind":format!("{:?}",io.kind()),"code":io.raw_os_error()}),
                );
            }
            cause = current.source();
        }
        let exited = matches!(
            tokio::time::timeout(Duration::from_millis(50), instance.wait_for_exit()).await,
            Ok(Ok(_))
        );
        eprintln!(
            "cache preservation diagnostic: {}",
            serde_json::json!({"actual_exit_observed":exited,"native_errors":native_errors,"error_classification":error.to_string()})
        );
        return Err(error.into());
    }
    let exit = crate::lifecycle::shutdown(&mut instance).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    verify_cache_after_owner_exit(&root, &cache, first.program().path(), old_digest).await?;
    println!(
        "public Rust cache effects evidence: {}",
        serde_json::json!({"one_transfer_for_concurrent_preparations":true,"same_complete_generation_returned":true,"actual_offline_hit":true,"offline_did_not_contact_source":true,"corrupt_index_detected":true,"corrupt_offline_did_not_contact_source":true,"exact_fixed_asset_refetched":true,"new_immutable_path_committed":true,"previous_generation_retained":true,"actual_running_program_sha_unchanged":true,"actual_management_remained_authenticated":true,"actual_normal_tree_exit":true})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn cancelled_preparation_releases_lock_after_native_cleanup_and_waiter_can_complete(
) -> TestResult {
    let (asset, bytes) = fixture()?;
    let mirror = Mirror::new(bytes).await?;
    mirror.stall_next.store(true, Ordering::SeqCst);
    let root = tempfile::Builder::new()
        .prefix("vsc-cancel-")
        .tempdir()?
        .keep();
    let cache_root = root.join("cache");
    let cache =
        ProgramCache::new(verysync_sidecar::LocalAbsolutePath::parse(&cache_root).unwrap())?
            .source_url(
                verysync_sidecar::releases::DownloadSourceUrl::parse(mirror.url.clone().as_str())
                    .unwrap(),
            );
    let first_cache = cache.clone();
    let first_asset = asset.clone();
    let first = tokio::spawn(async move {
        first_cache
            .resolve(first_asset, CachePolicy::DownloadMissing)
            .await
    });
    actual_partial(&cache_root).await;
    let limited = cache
        .clone()
        .timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_millis(150)).unwrap());
    assert!(matches!(
        limited
            .resolve(asset.clone(), CachePolicy::DownloadMissing)
            .await,
        Err(Error::Timeout { .. })
    ));
    assert!(!first.is_finished());
    assert_eq!(mirror.requests.load(Ordering::SeqCst), 1);
    let waiter =
        tokio::spawn(async move { cache.resolve(asset, CachePolicy::DownloadMissing).await });
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let ready = tokio::time::timeout(Duration::from_secs(15), waiter).await???;
    assert_eq!(ready.status(), CacheStatus::Downloaded);
    assert_eq!(generation_count(&cache_root), 1);
    assert_eq!(mirror.requests.load(Ordering::SeqCst), 2);
    let executable = ready.program().path();
    let generation = executable.parent().ok_or("missing cache generation")?;
    let provenance = generation.join("generation.json");
    let mut paths = std::fs::read_dir(generation)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.sort();
    let mut expected = vec![executable.to_owned(), provenance.clone()];
    expected.sort();
    assert_eq!(
        paths, expected,
        "complete generation contains unexpected files"
    );
    assert!(std::fs::symlink_metadata(executable)?.is_file());
    assert!(std::fs::symlink_metadata(&provenance)?.is_file());
    let record: serde_json::Value = serde_json::from_slice(&std::fs::read(&provenance)?)?;
    assert_eq!(record["schema"], 2);
    assert_eq!(
        record["generation"],
        generation.file_name().unwrap().to_str().unwrap()
    );
    assert_eq!(record["version"], ready.asset().version().as_str());
    assert_eq!(record["target"], ready.asset().target().id());
    assert_eq!(
        record["archive_sha256"],
        serde_json::to_value(ready.asset().archive_sha256())?
    );
    let bytes = std::fs::read(executable)?;
    assert_eq!(record["executable_bytes"], bytes.len());
    assert_eq!(
        record["executable_sha256"],
        serde_json::to_value(<[u8; 32]>::from(Sha256::digest(bytes)))?
    );
    println!(
        "public Rust cache cancellation evidence: {}",
        serde_json::json!({"actual_partial_archive_observed":true,"bounded_lock_wait_timed_out":true,"lock_timeout_did_not_cancel_original_owner":true,"caller_future_cancelled":true,"waiting_preparation_completed":true,"exactly_one_complete_generation":true,"cancelled_partial_generation_removed":true,"only_exact_core_materialized":true,"exact_provenance_record_verified":true})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn malformed_indices_and_changed_program_bytes_are_never_offline_hits() -> TestResult {
    use std::io::{Seek, SeekFrom, Write};
    let (asset, bytes) = fixture()?;
    let mirror = Mirror::new(bytes).await?;
    let root = tempfile::Builder::new()
        .prefix("vsc-corrupt-")
        .tempdir()?
        .keep();
    let cache_root = root.join("cache");
    let cache =
        ProgramCache::new(verysync_sidecar::LocalAbsolutePath::parse(&cache_root).unwrap())?
            .source_url(
                verysync_sidecar::releases::DownloadSourceUrl::parse(mirror.url.clone().as_str())
                    .unwrap(),
            );
    let ready = cache
        .resolve(asset.clone(), CachePolicy::DownloadMissing)
        .await?;
    let marker = cache_root.join(".verysync-sidecar-cache-v1");
    let index_path = std::fs::read_dir(&marker)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "json"))
        .ok_or("index missing")?;
    let original = std::fs::read(&index_path)?;
    let original_value: serde_json::Value = serde_json::from_slice(&original)?;
    for field in ["generation", "version", "archive_sha256", "malformed"] {
        let mut value = original_value.clone();
        match field {
            "generation" => value["generation"] = serde_json::json!("../outside"),
            "version" => value["version"] = serde_json::json!("v999.0.0"),
            "archive_sha256" => value["archive_sha256"] = serde_json::json!(vec![0; 32]),
            _ => (),
        }
        std::fs::write(
            &index_path,
            if field == "malformed" {
                b"{".to_vec()
            } else {
                serde_json::to_vec(&value)?
            },
        )?;
        assert!(
            matches!(
                cache.resolve(asset.clone(), CachePolicy::Offline).await,
                Err(Error::InvalidArtifact { .. })
            ),
            "corrupt index case {field}"
        );
        assert_eq!(mirror.requests.load(Ordering::SeqCst), 1);
    }
    std::fs::write(&index_path, original)?;
    let mut program = std::fs::OpenOptions::new()
        .write(true)
        .open(ready.program().path())?;
    program.seek(SeekFrom::Start(0))?;
    program.write_all(b"bad!")?;
    program.sync_all()?;
    drop(program);
    assert!(matches!(
        cache.resolve(asset.clone(), CachePolicy::Offline).await,
        Err(Error::InvalidArtifact { .. })
    ));
    assert_eq!(mirror.requests.load(Ordering::SeqCst), 1);
    let recovered = cache.resolve(asset, CachePolicy::DownloadMissing).await?;
    assert_eq!(recovered.status(), CacheStatus::Downloaded);
    assert_ne!(ready.program().path(), recovered.program().path());
    assert_eq!(mirror.requests.load(Ordering::SeqCst), 2);
    assert_eq!(&std::fs::read(ready.program().path())?[..4], b"bad!");
    let offline = cache
        .resolve(recovered.asset().clone(), CachePolicy::Offline)
        .await?;
    assert_eq!(offline.program().path(), recovered.program().path());
    assert_eq!(mirror.requests.load(Ordering::SeqCst), 2);
    println!(
        "public Rust cache integrity evidence: {}",
        serde_json::json!({"index_path_escape_rejected":true,"index_version_mismatch_rejected":true,"index_archive_identity_mismatch_rejected":true,"malformed_index_rejected":true,"actual_changed_executable_detected":true,"corrupt_offline_never_downloaded":true,"exact_asset_repaired_to_new_path":true,"old_corrupt_path_not_overwritten":true,"repaired_bytes_verified_offline":true})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn runtime_shutdown_cleans_cache_files_and_releases_its_native_lease() -> TestResult {
    let (asset, bytes) = fixture()?;
    let root = tempfile::Builder::new()
        .prefix("vsc-runtime-")
        .tempdir()?
        .keep();
    let cache_root = root.join("cache");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mirror = runtime.block_on(async {
        let mirror = Mirror::new(bytes).await?;
        mirror.stall_next.store(true, Ordering::SeqCst);
        let cache =
            ProgramCache::new(verysync_sidecar::LocalAbsolutePath::parse(&cache_root).unwrap())?
                .source_url(
                    verysync_sidecar::releases::DownloadSourceUrl::parse(
                        mirror.url.clone().as_str(),
                    )
                    .unwrap(),
                );
        let transfer =
            tokio::spawn(async move { cache.resolve(asset, CachePolicy::DownloadMissing).await });
        actual_partial(&cache_root).await;
        drop(transfer);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(mirror)
    })?;
    drop(runtime);
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while generation_count(&cache_root) != 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(generation_count(&cache_root), 0);
    let marker = cache_root.join(".verysync-sidecar-cache-v1");
    let lock = std::fs::read_dir(&marker)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "lock"))
        .ok_or("preparation lock missing")?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock)?;
    loop {
        match std::fs::File::try_lock(&file) {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(error) => return Err(error.into()),
        }
    }
    std::fs::File::unlock(&file)?;
    drop(file);
    println!(
        "public Rust cache runtime cancellation evidence: {}",
        serde_json::json!({"actual_partial_before_shutdown":true,"caller_runtime_dropped":true,"native_cleanup_without_executor":true,"incomplete_generation_removed":true,"actual_preparation_lock_released":true})
    );
    drop(mirror);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

const PERSISTENT_ROOT: &str = "VERYSYNC_CACHE_PERSISTENT_TEST_ROOT";
const PERSISTENT_EXE: &str = "VERYSYNC_CACHE_PERSISTENT_TEST_EXE";
const PERSISTENT_DIGEST: &str = "VERYSYNC_CACHE_PERSISTENT_TEST_SHA256";

#[tokio::test]
#[ignore = "requires the private engine and cache supplied by the owner exit test"]
async fn persistent_cache_test_child() -> TestResult {
    use verysync_sidecar::{managed::ManagedLifetime, LocalProgram};
    let root = std::env::var_os(PERSISTENT_ROOT).ok_or("missing persistent cache root")?;
    let root = PathBuf::from(root);
    let program =
        PathBuf::from(std::env::var_os(PERSISTENT_EXE).ok_or("private engine image missing")?);
    let pin: [u8; 32] = serde_json::from_str(&std::env::var(PERSISTENT_DIGEST)?)?;
    let state = root.join("persisted");
    #[cfg(unix)]
    let endpoint = ManagementEndpoint::unix_socket(
        verysync_sidecar::LocalAbsolutePath::parse(state.join("gui.sock")).unwrap(),
    )?;
    #[cfg(windows)]
    let endpoint = {
        let probe = crate::test_net::bind_loopback_excluding_default()?;
        ManagementEndpoint::http(&format!("http://{}/", probe.local_addr()?))?
    };
    let instance = ManagedInstance::start(
        ManagedOptions::new(
            LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(program)?)
                .expected_sha256(pin),
            verysync_sidecar::LocalAbsolutePath::parse(&state)?,
            crate::test_net::managed_bind_target(&state, &endpoint)?,
        )?
        .lifetime(ManagedLifetime::Persistent),
    )
    .await?;
    let note = serde_json::json!({
        "pid":instance.process_id(),
        "http":instance.client().endpoint().http_url().map(|url| url.as_str()),
        "device":instance.client().instance().device_id,
        "sha256":instance.program_info().sha256,
    });
    std::fs::write(
        root.join("persistent-test.json"),
        serde_json::to_vec(&note)?,
    )?;
    assert!(instance.log_health().is_none());
    Ok(())
}

async fn verify_cache_after_owner_exit(
    root: &Path,
    cache: &ProgramCache,
    executable: &Path,
    pin: [u8; 32],
) -> TestResult {
    use verysync_sidecar::{ApiKey, Client, ConnectOptions, DeviceId};

    struct Owner(std::process::Child);
    impl Drop for Owner {
        fn drop(&mut self) {
            if matches!(self.0.try_wait(), Ok(None)) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }
    // Preserve the child transcript without mixing its test summary into the
    // externally verified summary of the parent test binary.
    let transcript = root.join("persistent-cache-child.log");
    let log = std::fs::File::create_new(&transcript)?;
    let mut child = Owner(
        std::process::Command::new(std::env::current_exe()?)
            .args([
                "--ignored",
                "--exact",
                "persistent_cache_test_child",
                "--nocapture",
            ])
            .stdout(log.try_clone()?)
            .stderr(log)
            .env(PERSISTENT_ROOT, root)
            .env(PERSISTENT_EXE, executable)
            .env(PERSISTENT_DIGEST, serde_json::to_string(&pin)?)
            .spawn()?,
    );
    let status = tokio::time::timeout(Duration::from_secs(35), async {
        loop {
            if let Some(status) = child.0.try_wait()? {
                return Ok::<_, std::io::Error>(status);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    drop(child);
    for line in std::fs::read_to_string(transcript)?.lines() {
        println!("persistent SDK child: {line}");
    }
    assert!(status??.success());
    let note: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("persistent-test.json"))?)?;
    let actual_pin: [u8; 32] = serde_json::from_value(note["sha256"].clone())?;
    assert_eq!(actual_pin, pin);
    let pid = u32::try_from(
        note["pid"]
            .as_u64()
            .ok_or("missing original persistent PID")?,
    )?;
    let state = root.join("persisted");
    #[cfg(unix)]
    let endpoint = ManagementEndpoint::unix_socket(
        verysync_sidecar::LocalAbsolutePath::parse(state.join("gui.sock")).unwrap(),
    )?;
    #[cfg(windows)]
    let endpoint =
        ManagementEndpoint::http(note["http"].as_str().ok_or("missing private endpoint")?)?;
    let settings = crate::setting_dat::read(&state)?;
    let key = ApiKey::new(crate::setting_dat::credential(&settings)?)?;
    let id: DeviceId = serde_json::from_value(note["device"].clone())?;
    let client =
        Client::connect(ConnectOptions::new(endpoint, key).expected_device_id(id.clone())).await?;
    #[cfg(windows)]
    let process = {
        use std::os::windows::io::{FromRawHandle, OwnedHandle};
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE};
        // The checked PID was returned by the exact owned helper and is still live.
        #[allow(unsafe_code)]
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: OpenProcess returned one live handle for the exact fixture.
        #[allow(unsafe_code)]
        unsafe {
            OwnedHandle::from_raw_handle(handle)
        }
    };
    let evidence: TestResult = async {
        assert_eq!(client.system_status().await?.device_id, id);
        let inventory = cache
            .inventory(
                Vec::new(),
                verysync_sidecar::managed::InventoryLimit::new(64)?,
            )
            .await?;
        let retained = inventory
            .generations
            .iter()
            .find(|entry| {
                entry.directory()
                    == executable
                        .parent()
                        .expect("cached program is inside its generation")
            })
            .ok_or("original persistent program missing")?;
        assert!(!retained.observed_running && !retained.rollback_retained);
        assert_eq!(retained.executable_sha256, Some(pin));
        assert_eq!(
            <[u8; 32]>::from(Sha256::digest(std::fs::read(executable)?)),
            pin
        );
        Ok(())
    }
    .await;
    client.admin().request_shutdown().await?;
    #[cfg(unix)]
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            // SAFETY: Signal zero observes precisely this test-owned PID and sends no signal.
            #[allow(unsafe_code)]
            let present = unsafe { libc::kill(pid.try_into()?, 0) };
            if present != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                return TestResult::Ok(());
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await??;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{
            Foundation::WAIT_OBJECT_0, System::Threading::WaitForSingleObject,
        };
        // SAFETY: The retained handle remains live until this synchronous wait returns.
        #[allow(unsafe_code)]
        let observed = unsafe { WaitForSingleObject(process.as_raw_handle(), 15_000) };
        assert_eq!(observed, WAIT_OBJECT_0);
    }
    evidence?;
    println!("cache persistent fixture owner_exited=true same_device_alive=true use_unknown=true sha_unchanged=true exact_core_exit=true");
    Ok(())
}

#[path = "common/lifecycle.rs"]
pub mod lifecycle;
