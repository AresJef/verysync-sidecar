use super::{identity, linux_version, Reply, ScriptedServer, TestResult, ID};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    process::{Child, Command},
    time::Duration,
};
use verysync_sidecar::{
    files::ResourcePath, files::ResourceVolumeId, files::VerifiedDownloadOptions,
    managed::inspect_download_staging, managed::reclaim_download_staging,
    managed::DownloadStagingEntry, managed::DownloadStagingId, managed::DownloadStagingReclaim,
    managed::DownloadStagingState, Client, Error, OperationOptions, PathStyle,
};

const PREFIX: &[u8] = b"ordinary sy";

async fn start_download() -> TestResult<(
    ScriptedServer,
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<()>,
)> {
    let identity = || Reply::json(serde_json::json!({"myID":ID,"startTime":"same-instance"}));
    let data = b"ordinary synthetic file";
    let (started, arrived) = tokio::sync::oneshot::channel();
    let (release, resume) = tokio::sync::oneshot::channel();
    let fixture = ScriptedServer::with_controls(
        vec![
            linux_version(),
            identity(),
            identity(),
            Reply::json(serde_json::json!({
                "path":"item","name":"item","size":data.len(),"mode":420,"modified":"synthetic",
                "isDir":false,"checksums":{"sha256":format!("{:x}", Sha256::digest(data))}
            })),
            identity(),
            Reply {
                status: 200,
                body: data.to_vec(),
                headers: String::new(),
                delay: Duration::ZERO,
            },
        ],
        None,
        Some((6, started, resume)),
    )
    .await?;
    Ok((fixture, arrived, release))
}

async fn one_entry(root: &Path) -> TestResult<DownloadStagingEntry> {
    let mut entries = inspect_download_staging(
        verysync_sidecar::LocalAbsolutePath::parse(root).unwrap(),
        Default::default(),
    )
    .await?
    .entries;
    assert_eq!(entries.len(), 1, "{entries:?}");
    Ok(entries.remove(0))
}

fn staged_file(root: &Path, id: &DownloadStagingId) -> std::path::PathBuf {
    root.join(format!(".verysync-download-{}", id.as_str()))
        .join("download.part")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staging_distinguishes_live_handed_off_abandoned_and_repeated_cleanup() -> TestResult {
    for abort in [false, true] {
        let root = tempfile::tempdir()?;
        let output = root.path().join("never-published");
        let sentinel = root.path().join("other-file");
        fs::write(&sentinel, b"keep this file")?;
        let (fixture, entered, release) = start_download().await?;
        let client = Client::connect(fixture.options()?).await?;
        let path = ResourcePath::root(ResourceVolumeId::parse("test-volume")?, PathStyle::Unix)
            .child(&verysync_sidecar::files::PathSegment::parse("item").unwrap())?;
        let (cancel, signal) = tokio::sync::watch::channel(false);
        let dest = output.clone();
        let download = tokio::spawn(async move {
            client
                .files()
                .download_file_and_verify(
                    &path,
                    &verysync_sidecar::LocalAbsolutePath::parse(&dest).unwrap(),
                    VerifiedDownloadOptions::with_operation(
                        verysync_sidecar::ByteLimit::new(1024).unwrap(),
                        OperationOptions::new(
                            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(8)).unwrap(),
                        )
                        .cancel_wait_on(signal),
                    ),
                )
                .await
        });
        tokio::time::timeout(Duration::from_secs(3), entered).await??;
        let active = one_entry(root.path()).await?;
        assert_eq!(active.state, DownloadStagingState::Active);
        let staged = staged_file(root.path(), &active.id);
        tokio::time::timeout(Duration::from_secs(3), async {
            while fs::metadata(&staged)?.len() as usize != PREFIX.len() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            Ok::<_, std::io::Error>(())
        })
        .await??;
        let during = reclaim_download_staging(
            verysync_sidecar::LocalAbsolutePath::parse(root.path()).unwrap(),
            &active.id,
        )
        .await?;
        assert!(matches!(during, DownloadStagingReclaim::Preserved(_)));
        assert_eq!(fs::read(&staged)?, PREFIX);
        if abort {
            download.abort();
            assert!(download.await.unwrap_err().is_cancelled());
        } else {
            cancel.send(true)?;
            let report = download.await??;
            assert!(matches!(report.error, Some(Error::Cancelled { .. })));
            assert_eq!(report.retained_staging_path(), Some(staged.as_path()));
        }
        let _ = release.send(());
        assert_eq!(fixture.finish().await?.len(), 6);
        let stopped = one_entry(root.path()).await?;
        assert_eq!(active.id, stopped.id);
        if abort {
            assert_eq!(stopped.state, DownloadStagingState::Abandoned);
            assert_eq!(stopped.bytes, Some(PREFIX.len() as u64));
            let parent = verysync_sidecar::LocalAbsolutePath::parse(root.path())?;
            let (first, second) = tokio::join!(
                reclaim_download_staging(parent.clone(), &stopped.id),
                reclaim_download_staging(parent, &stopped.id)
            );
            let results = [first?, second?];
            assert_eq!(
                results
                    .iter()
                    .filter(|&&r| r == DownloadStagingReclaim::Reclaimed)
                    .count(),
                1,
                "{results:?}"
            );
            assert_eq!(
                reclaim_download_staging(
                    verysync_sidecar::LocalAbsolutePath::parse(root.path()).unwrap(),
                    &stopped.id
                )
                .await?,
                DownloadStagingReclaim::Missing
            );
            assert!(!staged.exists());
        } else {
            assert_eq!(stopped.state, DownloadStagingState::RetainedByCaller);
            assert_eq!(
                reclaim_download_staging(
                    verysync_sidecar::LocalAbsolutePath::parse(root.path()).unwrap(),
                    &stopped.id
                )
                .await?,
                DownloadStagingReclaim::Preserved(DownloadStagingState::RetainedByCaller)
            );
            assert_eq!(fs::read(&staged)?, PREFIX);
        }
        assert!(!output.exists());
        assert_eq!(fs::read(&sentinel)?, b"keep this file");
        println!("controlled staging lease: abort={abort} state={:?} prefix_bytes={} requests=6 final_exists=false sentinel=true",
                 stopped.state, PREFIX.len());
        root.close()?;
    }
    Ok(())
}

#[cfg(unix)]
#[path = "checkpoint_disk.rs"]
mod checkpoint_disk;

#[path = "checkpoint_transport.rs"]
mod checkpoint_transport;

#[test]
fn checkpoint_receipt_requires_exact_framing_and_redacts_both_fields() -> TestResult {
    use verysync_sidecar::managed::{CheckpointIssue, DownloadCheckpoint};

    let mut raw = [0xab; 49];
    raw[0] = 2;
    raw[17..].fill(0xcd);
    let receipt = DownloadCheckpoint::from_bytes(&raw)?;
    assert_eq!(receipt.as_bytes(), &raw);
    let other = DownloadCheckpoint::from_bytes(&[2; 49])?;
    assert!(format!("{receipt:?}") == format!("{other:?}"));
    assert!(format!("{receipt:#?}") == format!("{other:#?}"));
    for debug in [format!("{receipt:?}"), format!("{receipt:#?}")] {
        let debug = debug.to_ascii_lowercase();
        for fragment in ["abababab", "cdcdcdcd", "171, 171", "205, 205"] {
            assert!(!debug.contains(fragment));
        }
    }

    for length in [0, 1, 16, 17, 48] {
        assert!(matches!(
            DownloadCheckpoint::from_bytes(&raw[..length]),
            Err(verysync_sidecar::Error::DownloadCheckpointRejected {
                issue: CheckpointIssue::Invalid,
                source: None,
                ..
            })
        ));
    }
    assert!(matches!(
        DownloadCheckpoint::from_bytes(&[2; 50]),
        Err(verysync_sidecar::Error::DownloadCheckpointRejected {
            issue: CheckpointIssue::Invalid,
            source: None,
            ..
        })
    ));
    for magic in [0, 1, 3, 255] {
        raw[0] = magic;
        assert!(matches!(
            DownloadCheckpoint::from_bytes(&raw),
            Err(verysync_sidecar::Error::DownloadCheckpointRejected {
                issue: CheckpointIssue::Invalid,
                source: None,
                ..
            })
        ));
    }
    Ok(())
}

const CHILD_ROOT: &str = "VERYSYNC_STAGE_PROCESS_TEST_ROOT";

#[tokio::test]
#[ignore = "the staging test terminates this writer after observing its prefix"]
async fn staging_process_fixture() -> TestResult {
    let root = std::env::var_os(CHILD_ROOT).ok_or("missing staging fixture root")?;
    let root = std::path::PathBuf::from(root);
    if root.join("resume-transfer").try_exists()? {
        return checkpoint_transport::save_prefix(&root).await;
    }
    #[cfg(unix)]
    if root.join("checkpoint-phase").try_exists()? {
        return checkpoint_disk::hold_writer(&root);
    }
    let (fixture, entered, release) = start_download().await?;
    let client = Client::connect(fixture.options()?).await?;
    let path = ResourcePath::root(ResourceVolumeId::parse("test-volume")?, PathStyle::Unix)
        .child(&verysync_sidecar::files::PathSegment::parse("item").unwrap())?;
    let output = root.join("never-published");
    let download = tokio::spawn(async move {
        client
            .files()
            .download_file_and_verify(
                &path,
                &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
                VerifiedDownloadOptions::with_operation(
                    verysync_sidecar::ByteLimit::new(1024).unwrap(),
                    OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
                    ),
                ),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), entered).await??;
    let entry = one_entry(&root).await?;
    let staged = staged_file(&root, &entry.id);
    tokio::time::timeout(Duration::from_secs(3), async {
        while fs::metadata(&staged)?.len() as usize != PREFIX.len() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        Ok::<_, std::io::Error>(())
    })
    .await??;
    fs::write(root.join("writer-ready"), entry.id.as_str())?;
    // Keep both ends alive until the parent terminates this exact child.
    let _hold = (fixture, release);
    let report = download.await??;
    assert!(report.data_requests > 0);
    Err("the process test was expected to terminate this writer".into())
}

const CHILD: &str = "download_staging_contracts::staging_process_fixture";

struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn wait_for_writer(child: &mut OwnedChild, ready: &Path) -> TestResult {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !ready.is_file() {
        assert!(
            child.0.try_wait()?.is_none(),
            "the fixture exited without a staged prefix"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "staging fixture did not become ready"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

#[tokio::test]
async fn staging_reopens_after_the_actual_writer_process_exits() -> TestResult {
    let root = tempfile::tempdir()?;
    let mut child = OwnedChild(
        Command::new(std::env::current_exe()?)
            .args(["--ignored", "--exact", CHILD, "--nocapture"])
            .env(CHILD_ROOT, root.path())
            .stdout(tempfile::tempfile()?)
            .stderr(tempfile::tempfile()?)
            .spawn()?,
    );
    let ready = root.path().join("writer-ready");
    wait_for_writer(&mut child, &ready)?;
    let active = one_entry(root.path()).await?;
    assert_eq!(active.state, DownloadStagingState::Active);
    let staged = staged_file(root.path(), &active.id);
    assert_eq!(fs::read(&staged)?, PREFIX);
    assert_eq!(
        DownloadStagingId::parse(&fs::read_to_string(ready)?)?,
        active.id
    );
    child.0.kill()?;
    assert!(!child.0.wait()?.success());
    let observed = one_entry(root.path()).await?;
    assert_eq!(observed.id, active.id);
    assert_eq!(observed.state, DownloadStagingState::Abandoned);
    assert_eq!(observed.bytes, Some(PREFIX.len() as u64));
    assert_eq!(
        reclaim_download_staging(
            verysync_sidecar::LocalAbsolutePath::parse(root.path()).unwrap(),
            &observed.id
        )
        .await?,
        DownloadStagingReclaim::Reclaimed
    );
    assert!(!staged.exists());
    assert!(!root.path().join("never-published").exists());
    println!("separate writer process exited; parent recovered its 11-byte registered payload");
    root.close()?;
    Ok(())
}

#[tokio::test]
async fn staging_registration_failure_never_opens_the_download_body() -> TestResult {
    let root = tempfile::tempdir()?;
    let missing = root.path().join("uncreated-parent");
    let output = missing.join("not-created.bin");
    let sentinel = root.path().join("user-file");
    fs::write(&sentinel, b"keep the existing file")?;
    let fixture = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({
            "path":"item","name":"item","size":3,"mode":420,"modified":"synthetic",
            "isDir":false, "checksums":{"sha256":format!("{:x}", Sha256::digest(b"abc"))}
        })),
    ])
    .await?;
    let client = Client::connect(fixture.options()?).await?;
    let path = ResourcePath::root(ResourceVolumeId::parse("test-volume")?, PathStyle::Unix)
        .child(&verysync_sidecar::files::PathSegment::parse("item").unwrap())?;
    let report = client
        .files()
        .download_file_and_verify(
            &path,
            &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
            VerifiedDownloadOptions::with_operation(
                verysync_sidecar::ByteLimit::new(1024).unwrap(),
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
                ),
            ),
        )
        .await?;
    assert!(matches!(report.error, Some(Error::LocalIo { .. })));
    assert_eq!((report.staged_bytes, report.data_requests), (0, 0));
    assert!(report.retained_staging_path().is_none());
    assert!(!missing.exists());
    let traffic = fixture.finish().await?;
    assert_eq!(traffic.len(), 4);
    assert!(traffic
        .iter()
        .all(|request| !request.contains("/rest/f/api/raw/")));
    assert_eq!(fs::read(&sentinel)?, b"keep the existing file");
    println!("four preparation reads, zero raw-body requests, zero staged bytes, existing file preserved");
    Ok(())
}

#[tokio::test]
async fn incomplete_staging_inventory_cannot_authorize_reclamation() -> TestResult {
    use verysync_sidecar::{
        managed::{
            reclaim_abandoned_download_staging, DownloadStagingCleanupOptions,
            DownloadStagingInspectOptions, InventoryLimit,
        },
        operation::LimitResource,
        LocalAbsolutePath,
    };
    let root = tempfile::tempdir()?;
    let parent = LocalAbsolutePath::parse(root.path())?;
    for name in ["a", "b"] {
        let directory = root
            .path()
            .join(format!(".verysync-download-{}", name.repeat(32)));
        fs::create_dir(&directory)?;
        fs::write(directory.join("sentinel"), name)?;
    }
    let limit = InventoryLimit::new(1)?;
    let observed =
        inspect_download_staging(parent.clone(), DownloadStagingInspectOptions::new(limit)).await?;
    assert_eq!(observed.entries.len(), 1);
    assert!(!observed.indexes_complete);
    let error = reclaim_abandoned_download_staging(
        parent,
        DownloadStagingCleanupOptions::new(limit, Duration::ZERO),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        Error::LimitExceeded {
            resource: LimitResource::InventoryEntries,
            limit: 1,
            ..
        }
    ));
    for name in ["a", "b"] {
        let directory = root
            .path()
            .join(format!(".verysync-download-{}", name.repeat(32)));
        assert_eq!(fs::read_to_string(directory.join("sentinel"))?, name);
    }
    Ok(())
}
