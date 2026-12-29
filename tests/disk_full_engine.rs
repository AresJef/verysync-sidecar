//! Real bounded-filesystem exhaustion, separately provisioned by the CI driver.
#[path = "common/managed_fixture.rs"]
mod managed_fixture;
#[path = "common/resource_faults.rs"]
mod resource_faults;
#[path = "common/resource_fixture.rs"]
mod resource_fixture;
#[path = "common/net.rs"]
pub mod test_net;
use managed_fixture::{options, TestResult};
use std::{path::PathBuf, time::Duration};
use verysync_sidecar::{files::ResourceTransferOptions, Error, ManagedInstance};

fn disk_usage(volume: &std::path::Path) -> TestResult<(u64, u64)> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    let python = PathBuf::from(
        std::env::var_os("VERYSYNC_TEST_PYTHON").ok_or("missing bounded volume interpreter")?,
    );
    assert!(python.is_absolute());
    const SAMPLE: &str =
        "import json,shutil,sys; u=shutil.disk_usage(sys.argv[1]); print(json.dumps([u.total,u.free]))";
    let mut child = Command::new(python)
        .args(["-I", "-S", "-c", SAMPLE])
        .arg(volume)
        .stdout(Stdio::piped())
        .spawn()?;
    let mut bytes = Vec::new();
    let read = child
        .stdout
        .take()
        .unwrap()
        .take(257)
        .read_to_end(&mut bytes);
    let status = child.wait()?;
    assert!(read? <= 256 && status.success());
    let [capacity, free]: [u64; 2] = serde_json::from_slice(&bytes)?;
    assert!(capacity >= free);
    Ok((capacity, free))
}

fn bounded_filesystem() -> TestResult<(PathBuf, String, u64, u64)> {
    let path = PathBuf::from(
        std::env::var_os("VERYSYNC_TEST_BOUNDED_FS")
            .ok_or("explicit bounded filesystem required; use the CI driver")?,
    );
    let nonce = std::env::var("VERYSYNC_TEST_BOUNDED_FS_NONCE")?;
    assert!(nonce.len() == 64 && nonce.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(path.is_absolute() && path.is_dir());
    #[cfg(unix)]
    assert!(!std::fs::symlink_metadata(&path)?.file_type().is_symlink());
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        assert_eq!(
            path.file_name().unwrap(),
            std::ffi::OsStr::new(&format!("verysync-owned-{nonce}"))
        );
        assert!(path.parent().unwrap().parent().is_none());
        for directory in path.ancestors() {
            let metadata = std::fs::symlink_metadata(directory)?;
            assert!(metadata.is_dir());
            assert_eq!(metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT, 0);
        }
    }
    assert_eq!(
        std::fs::read_to_string(path.join("owned-volume.txt"))?,
        nonce
    );
    let (total, free) = disk_usage(&path)?;
    // A failed mount must never turn this into a host-disk filling test.
    assert!((4 * 1024 * 1024..=40 * 1024 * 1024).contains(&total));
    assert!(free >= 2 * 1024 * 1024 && free <= total);
    Ok((path, nonce, total, free))
}

#[tokio::test]
async fn public_real_disk_full_retains_prefix_and_recovers_after_explicit_release() -> TestResult {
    let (volume, nonce, capacity, free_before) = bounded_filesystem()?;
    let root = tempfile::Builder::new().prefix("vdf-").tempdir()?.keep();
    let state = root.join("core");
    let mut core = ManagedInstance::start(options(&state)?).await?;
    let identity = core.client().instance().device_id.clone();
    let volumes = core.client().files().resource_volumes().await?;
    let (profile, remote, _) = resource_fixture::owned_base(&core, &volumes)?;
    let source = profile.join("bounded-disk-source.bin");
    let total = 64 * 1024 * 1024;
    let generated = source.clone();
    let (pattern, expected) =
        tokio::task::spawn_blocking(move || resource_faults::write_pattern(&generated, total))
            .await??;
    let recovery_source = profile.join("bounded-disk-recovery.bin");
    let recovery_bytes = 1024 * 1024;
    let (_, recovery_hash) = resource_faults::write_pattern(&recovery_source, recovery_bytes)?;
    let config = std::fs::read(state.join("setting.dat"))?;
    let destination = volume.join("partial-download.bin");
    let options = ResourceTransferOptions::new(
        verysync_sidecar::ByteLimit::new(total).unwrap(),
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
    );
    // Keep an independent allocation even if the SDK removes the failed output.
    let reserve = volume.join("recovery-reserve.bin");
    let reserve_bytes = (free_before / 2).min(4 * 1024 * 1024);
    {
        use std::io::Write;
        let mut file = std::fs::File::create_new(&reserve)?;
        for _ in 0..reserve_bytes / pattern.len() as u64 {
            file.write_all(&pattern)?;
        }
        file.sync_all()?;
    }
    let (reserved_capacity, free_reserved) = disk_usage(&volume)?;
    assert_eq!(reserved_capacity, capacity);
    let allocated = std::fs::metadata(&reserve)?.len();
    assert!(allocated >= recovery_bytes && free_reserved >= 512 * 1024);
    assert!(free_reserved + allocated <= free_before);

    let client = core.client().clone();
    let files = client.files();
    let remote_source = remote
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse(
            "bounded-disk-source.bin",
        )?)?;
    let local = verysync_sidecar::LocalAbsolutePath::parse(&destination)?;
    let download = files.download_resource(&remote_source, &local, None, &options);
    tokio::pin!(download);
    // Poll the observer between transfer polls on this current-thread runtime.
    // Never wait for the error before opening a potentially unlinked prefix.
    let (observer, observed) = std::future::poll_fn(|cx| {
        use std::{future::Future, task::Poll};
        if let Poll::Ready(result) = download.as_mut().poll(cx) {
            panic!("download ended before a nonempty write: {result:?}");
        }
        match resource_faults::open_pattern(&destination) {
            Ok(file) => {
                let len = file.metadata()?.len();
                assert!(len < total);
                if len > 0 {
                    return Poll::Ready(Ok((file, len)));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Poll::Ready(Err(error)),
        }
        Poll::Pending
    })
    .await?;
    let result = download.await;
    let code = match result {
        Err(Error::LocalIo { source, .. }) => source.raw_os_error(),
        other => panic!("real full filesystem must return its native local I/O error: {other:?}"),
    };
    #[cfg(unix)]
    assert_eq!(code, Some(libc::ENOSPC));
    #[cfg(windows)]
    assert!(
        matches!(code, Some(39 | 112)),
        "native disk-full code: {code:?}"
    );
    let expected_pattern = pattern.clone();
    let prefix = tokio::task::spawn_blocking(move || {
        resource_faults::verify_reader(observer, &expected_pattern, total)
    })
    .await??;
    assert!((observed..total).contains(&prefix.0));
    let retained = match std::fs::symlink_metadata(&destination) {
        Ok(metadata) => {
            assert!(metadata.is_file());
            assert_eq!(
                resource_faults::verify_pattern(&destination, &pattern, total)?,
                prefix
            );
            Some(prefix.0)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let (failure_capacity, free_at_failure) = disk_usage(&volume)?;
    assert_eq!(failure_capacity, capacity);
    assert_eq!(
        std::fs::read_to_string(volume.join("owned-volume.txt"))?,
        nonce
    );
    let source_pattern = pattern.clone();
    let source_digest = tokio::task::spawn_blocking(move || {
        resource_faults::verify_pattern(&source, &source_pattern, total)
    })
    .await??;
    assert_eq!(source_digest, (total, expected));
    assert!(
        std::fs::read(state.join("setting.dat"))? == config,
        "private settings mismatch"
    );
    assert_eq!(core.client().system_status().await?.device_id, identity);
    assert_eq!(
        resource_faults::verify_pattern(&reserve, &pattern, allocated)?.0,
        allocated
    );
    std::fs::remove_file(&reserve)?;
    if retained.is_some() {
        std::fs::remove_file(&destination)?;
    }
    let (released_capacity, free_after_release) = disk_usage(&volume)?;
    assert_eq!(released_capacity, capacity);
    assert!(free_after_release > free_at_failure);
    let recovered = volume.join("explicit-recovery.bin");
    let receipt = core
        .client()
        .files()
        .download_resource(
            &remote.child(
                &verysync_sidecar::files::PathSegment::parse("bounded-disk-recovery.bin").unwrap(),
            )?,
            &verysync_sidecar::LocalAbsolutePath::parse(&recovered).unwrap(),
            None,
            &options,
        )
        .await?;
    assert_eq!(
        (receipt.bytes, receipt.sha256),
        (recovery_bytes, recovery_hash)
    );
    assert_eq!(
        resource_faults::verify_pattern(&recovered, &pattern, recovery_bytes)?,
        (recovery_bytes, recovery_hash)
    );
    assert_eq!(
        std::fs::read_to_string(volume.join("owned-volume.txt"))?,
        nonce
    );
    assert!(
        std::fs::read(state.join("setting.dat"))? == config,
        "private settings mismatch"
    );
    let normal = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(
        normal.tree_stopped && normal.state_released && !normal.forced && normal.code == Some(0)
    );
    assert!(!destination.try_exists()? && !reserve.try_exists()?);
    std::fs::remove_file(recovered)?;
    println!(
        "native disk-full evidence: {}",
        serde_json::json!({"capacity_bytes":capacity,"free_before_bytes":free_before,
        "reserve_bytes":allocated,"free_reserved_bytes":free_reserved,
        "observed_prefix_bytes":observed,"verified_prefix_bytes":prefix.0,
        "free_at_failure_bytes":free_at_failure,"free_after_explicit_release_bytes":free_after_release,
        "native_disk_full_error":code,"source_bytes":total,"retained_exact_prefix_bytes":retained,
        "actual_source_configuration_identity_preserved":true,"sentinel_preserved":true,
        "explicit_release_and_new_download_complete":true,"recovery_bytes":recovery_bytes,
        "actual_normal_owned_tree_exit":true})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[path = "common/lifecycle.rs"]
pub mod lifecycle;
