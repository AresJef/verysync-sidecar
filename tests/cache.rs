//! Public cache admission, offline and fixed identity contracts.
#![cfg(feature = "download")]
#[path = "common/net.rs"]
pub mod test_net;
use verysync_sidecar::{managed::CachePolicy, releases::official_programs, Error, ProgramCache};

#[tokio::test]
async fn an_offline_miss_does_not_create_directories_or_contact_a_source() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("absent-cache");
    let cache =
        ProgramCache::new(verysync_sidecar::LocalAbsolutePath::parse(&directory).unwrap()).unwrap();
    let result = cache
        .resolve(official_programs().unwrap().remove(0), CachePolicy::Offline)
        .await;
    assert!(matches!(result, Err(Error::CacheMiss { .. })));
    assert!(!directory.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn an_explicit_empty_private_root_can_be_initialized_without_a_timed_marker_race() {
    use std::os::unix::fs::DirBuilderExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("empty-private");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let listener = crate::test_net::bind_loopback_excluding_default_async()
        .await
        .unwrap();
    let source = format!("http://{}/fixed", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 4096];
        let _ = stream.read(&mut request).await.unwrap();
        stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    let result = ProgramCache::new(verysync_sidecar::LocalAbsolutePath::parse(&directory).unwrap())
        .unwrap()
        .source_url(source)
        .resolve(
            official_programs().unwrap().remove(0),
            CachePolicy::DownloadMissing,
        )
        .await;
    assert!(matches!(result, Err(Error::Http { .. })));
    server.await.unwrap();
    assert!(directory.join(".verysync-sidecar-cache-v1").is_dir());
}

#[tokio::test]
async fn quota_and_incomplete_indexes_fail_closed_before_any_archive_request(
) -> Result<(), Box<dyn std::error::Error>> {
    use verysync_sidecar::{
        managed::{CacheAutoCleanup, CachePruneOptions, CacheQuota, InventoryLimit},
        operation::LimitResource,
        LocalAbsolutePath,
    };
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("private");
    let listener = test_net::bind_loopback_excluding_default()?;
    listener.set_nonblocking(true)?;
    let mirror = format!("http://{}/archive", listener.local_addr()?).parse()?;
    let cache = ProgramCache::new(LocalAbsolutePath::parse(&root)?)?.source_url(mirror);
    let asset = official_programs()?.remove(0);
    let limited = cache.clone().quota(CacheQuota::new(Some(1), None)?);
    assert!(matches!(
        limited
            .resolve(asset.clone(), CachePolicy::DownloadMissing)
            .await,
        Err(Error::LimitExceeded {
            resource: LimitResource::CacheBytes,
            limit: 1,
            ..
        })
    ));
    let marker = root.join(".verysync-sidecar-cache-v1");
    let untrusted = marker.join("unknown.json");
    std::fs::create_dir(&untrusted)?;
    let sentinel = untrusted.join("caller-data");
    std::fs::write(&sentinel, b"keep")?;
    let limit = InventoryLimit::new(1)?;
    let inventory = cache.inventory(vec![], limit).await?;
    assert!(!inventory.indexes_complete);
    let options = CachePruneOptions::new(true, limit, vec![])?;
    assert!(matches!(
        cache.prune_retained(options).await,
        Err(Error::LimitExceeded {
            resource: LimitResource::InventoryEntries,
            limit: 1,
            ..
        })
    ));
    let cleanup = cache.auto_cleanup(CacheAutoCleanup::Conservative);
    assert!(matches!(
        cleanup.resolve(asset, CachePolicy::DownloadMissing).await,
        Err(Error::LimitExceeded {
            resource: LimitResource::InventoryEntries,
            ..
        })
    ));
    assert_eq!(std::fs::read(sentinel)?, b"keep");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    Ok(())
}

type CacheResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

// A synthetic, inert ELF header exercises archive checks without starting a program.
fn pinned_archive(
    root: &std::path::Path,
) -> CacheResult<(verysync_sidecar::OfficialProgram, Vec<u8>)> {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use verysync_sidecar::{
        releases::{
            ArchiveFormat, BuildVariant, PinnedProgramSpec, ProgramArchitecture, ProgramOs,
        },
        OfficialProgram, PinnedVersion, ProgramTarget,
    };
    let path = root.join("fixture.zip");
    let mut zip = rawzip::ZipArchiveWriter::new(std::fs::File::create_new(&path)?);
    let mut binary = [0u8; 64];
    binary[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    binary[16] = 2;
    binary[18] = 62;
    let (mut member, config) = zip
        .new_file("fixture/verysync")
        .unix_permissions(0o100700)
        .start()?;
    let mut writer = config.wrap(&mut member);
    writer.write_all(&binary)?;
    let (_, descriptor) = writer.finish()?;
    member.finish(descriptor)?;
    zip.finish()?;
    let bytes = std::fs::read(path)?;
    let spec = PinnedProgramSpec::new(
        PinnedVersion::new("v2.33.2")?,
        ProgramTarget::new(
            ProgramOs::Linux,
            ProgramArchitecture::Amd64,
            BuildVariant::Standard,
        ),
        "https://synthetic.invalid/fixture.zip".parse()?,
        bytes.len() as u64,
        format!("{:x}", Sha256::digest(&bytes)),
        ArchiveFormat::Zip,
        "verysync".into(),
    );
    Ok((OfficialProgram::from_pinned_manifest(spec)?, bytes))
}

#[tokio::test]
async fn one_publisher_and_seventeen_waiters_share_one_archive_without_starving_commit(
) -> CacheResult {
    tokio::time::timeout(std::time::Duration::from_secs(20), exercise_publishers()).await?
}

async fn exercise_publishers() -> CacheResult {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use verysync_sidecar::{
        managed::{CacheQuota, CacheStatus},
        operation::LimitResource,
        LocalAbsolutePath, NonZeroTimeout,
    };
    let root = tempfile::tempdir()?;
    let (asset, bytes) = pinned_archive(root.path())?;
    for limited in [true, false] {
        let listener = test_net::bind_loopback_excluding_default_async().await?;
        let directory = root
            .path()
            .join(if limited { "quota" } else { "concurrent" });
        let mut cache = ProgramCache::new(LocalAbsolutePath::parse(directory)?)?
            .source_url(format!("http://{}/fixture.zip", listener.local_addr()?).parse()?)
            .timeout(NonZeroTimeout::from_secs(8)?);
        if limited {
            // The compressed archive fits. The extracted program plus provenance does not.
            cache = cache.quota(CacheQuota::new(Some(asset.archive_bytes()), None)?);
        }
        let mut tasks = tokio::task::JoinSet::new();
        let count = if limited { 1 } else { 18 };
        let (polled, mut entered) = tokio::sync::mpsc::channel(count);
        for _ in 0..count {
            let cache = cache.clone();
            let asset = asset.clone();
            let polled = polled.clone();
            tasks.spawn(async move {
                let mut pending =
                    std::pin::pin!(cache.resolve(asset, CachePolicy::DownloadMissing));
                // The response is withheld until every resolver has actually entered admission.
                tokio::select! {
                    biased;
                    result = &mut pending => panic!("premature cache result: {result:?}"),
                    () = std::future::ready(()) => {}
                }
                polled.send(()).await.unwrap();
                pending.await
            });
        }
        drop(polled);
        for _ in 0..count {
            entered
                .recv()
                .await
                .ok_or("resolver did not enter admission")?;
        }
        let (socket, _) =
            tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept()).await??;
        let mut input = BufReader::new(socket);
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") {
            assert!(input.read_line(&mut request).await? > 0);
            assert!(request.len() < 16384);
        }
        assert!(request.starts_with("GET /fixture.zip "));
        let mut stream = input.into_inner();
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                )
                .as_bytes(),
            )
            .await?;
        stream.write_all(&bytes).await?;
        drop(stream);
        let mut hits = 0;
        let mut published = 0;
        while let Some(result) = tasks.join_next().await {
            let result = result?;
            if limited {
                assert!(
                    matches!(result, Err(Error::LimitExceeded { resource: LimitResource::CacheBytes, limit, .. }) if limit == bytes.len())
                );
            } else {
                match result?.status() {
                    CacheStatus::VerifiedHit => hits += 1,
                    CacheStatus::Downloaded => published += 1,
                }
            }
        }
        if limited {
            assert!(matches!(
                cache.resolve(asset.clone(), CachePolicy::Offline).await,
                Err(Error::CacheMiss { .. })
            ));
        } else {
            assert_eq!((published, hits), (1, 17));
        }
        let listener = listener.into_std()?;
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn cache_roots_reject_links_and_shared_permissions_before_admission(
) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::{symlink, PermissionsExt};
    use verysync_sidecar::{operation::SafetyRule, LocalAbsolutePath};
    let temp = tempfile::tempdir()?;
    let private = temp.path().join("private");
    let shared = temp.path().join("shared");
    let link = temp.path().join("alias");
    for (path, mode) in [(&private, 0o700), (&shared, 0o755)] {
        std::fs::create_dir(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    symlink(&private, &link)?;

    let listener = test_net::bind_loopback_excluding_default_async().await?;
    let source = format!("http://{}/fixed", listener.local_addr()?)
        .parse::<verysync_sidecar::releases::DownloadSourceUrl>()?;
    let asset = official_programs()?.remove(0);
    for suffix in ["", "/", "///"] {
        for (root, rule) in [
            (&link, SafetyRule::UnsafePath),
            (&shared, SafetyRule::Permissions),
        ] {
            let mut path = root.clone().into_os_string();
            path.push(suffix);
            let cache =
                ProgramCache::new(LocalAbsolutePath::new(path.into())?)?.source_url(source.clone());
            for policy in [CachePolicy::Offline, CachePolicy::DownloadMissing] {
                let result = tokio::select! {
                    result = cache.resolve(asset.clone(), policy) => result,
                    connection = listener.accept() => panic!("unexpected cache connection: {connection:?}"),
                };
                assert!(
                    matches!(result, Err(Error::SafetyRejected { rule: actual, .. }) if actual == rule),
                    "{policy:?} {suffix:?}: {result:?}"
                );
                assert_eq!(std::fs::read_dir(&private)?.count(), 0);
                assert_eq!(std::fs::read_dir(&shared)?.count(), 0);
            }
        }
    }
    let cache = ProgramCache::new(LocalAbsolutePath::new(private.join(""))?)?.source_url(source);
    assert!(matches!(
        cache.resolve(asset, CachePolicy::Offline).await,
        Err(Error::CacheMiss { .. })
    ));
    assert_eq!(std::fs::read_dir(&private)?.count(), 0);
    assert_eq!(
        listener.into_std()?.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    Ok(())
}
