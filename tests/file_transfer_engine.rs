//! Actual file payloads through public APIs, independent of raw characterization.
#[path = "common/concurrent_http.rs"]
pub mod concurrent_http;
#[path = "common/http_proxy.rs"]
pub mod http_proxy;
#[path = "common/http_wire.rs"]
pub mod http_wire;
pub use http_wire::net as test_net;
#[path = "common/download_failure_diagnostics.rs"]
mod download_failure_diagnostics;
#[path = "file_transfer_engine/file_only_download.rs"]
mod file_only_download;
#[path = "file_transfer_engine/heap_observation.rs"]
mod heap_observation;
#[path = "common/managed_fixture.rs"]
mod managed_fixture;
#[path = "file_transfer_engine/production_reliability.rs"]
mod production_reliability;
#[path = "file_transfer_engine/production_upload_fault.rs"]
mod production_upload_fault;
#[path = "common/resource_faults.rs"]
mod resource_faults;
#[path = "common/resource_fixture.rs"]
mod resource_fixture;
#[path = "file_transfer_engine/single_file_version_probe.rs"]
mod single_file_version_probe;
#[path = "file_transfer_engine/verified_file_download.rs"]
mod verified_file_download;
use managed_fixture::{options, TestResult};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, io::Read, path::Path, time::Duration};
use verysync_sidecar::{
    files::ResourceArchiveFormat, files::ResourceByteRange, files::ResourceChecksum,
    files::ResourcePath, files::ResourceTransferOptions, files::ResourceUploadConflict,
    folders::CreateFolderOptions, Error, FolderId, ManagedInstance, TargetPath,
};

async fn mount(
    core: &ManagedInstance,
) -> TestResult<(std::path::PathBuf, ResourcePath, std::path::PathBuf)> {
    let volumes = core.client().files().resource_volumes().await?;
    resource_fixture::owned_base(core, &volumes)
}
fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[tokio::test]
async fn verified_upload_native_checks_destination_bytes_without_replacing_an_existing_match(
) -> TestResult {
    use verysync_sidecar::{files::VerifiedUploadOutcome, OperationOptions};
    let root = tempfile::Builder::new().prefix("vs-upload-").tempdir()?;
    let mut core = ManagedInstance::start(options(&root.path().join("c"))?).await?;
    let verified: TestResult = async {
        let (profile, volume, _) = mount(&core).await?;
        let source = root.path().join("source.txt");
        let bytes = b"fixed upload bytes, independently compared";
        std::fs::write(&source, bytes)?;
        let remote = volume.clone().child(&verysync_sidecar::files::PathSegment::parse("upload-target.txt").unwrap())?;
        let limits = || OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap());
        let first = core.client().files().upload_file_and_verify(
            &remote, &verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap(), ResourceUploadConflict::RejectExisting, verysync_sidecar::ByteLimit::new(1024).unwrap(), limits(),
        ).await?;
        assert_eq!(first.outcome, VerifiedUploadOutcome::CurrentMatches, "{first:?}");
        assert!(first.write.dispatched && first.write.response_complete);
        assert_eq!(first.observed.as_ref().map(|f| (f.bytes, f.sha256)), Some((bytes.len() as u64, digest(bytes))));
        let target = profile.join("upload-target.txt");
        assert_eq!(std::fs::read(&target)?, bytes);
        let matched = core.client().files().upload_file_and_verify(
            &remote, &verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap(), ResourceUploadConflict::Replace, verysync_sidecar::ByteLimit::new(1024).unwrap(), limits(),
        ).await?;
        assert_eq!(matched.outcome, VerifiedUploadOutcome::AlreadyMatches);
        assert!(!matched.write.dispatched);
        std::fs::write(&source, b"different private source bytes")?;
        let conflict = core.client().files().upload_file_and_verify(
            &remote, &verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap(), ResourceUploadConflict::RejectExisting, verysync_sidecar::ByteLimit::new(1024).unwrap(), limits(),
        ).await?;
        assert!(matches!(conflict.original, Some(Err(Error::ResourceAlreadyExists { .. }))));
        assert!(!conflict.write.dispatched);
        assert_eq!(std::fs::read(&target)?, bytes);
        std::fs::write(&source, b"")?;
        let empty = core.client().files().upload_file_and_verify(
            &volume.child(&verysync_sidecar::files::PathSegment::parse("upload-empty.txt").unwrap())?, &verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap(), ResourceUploadConflict::RejectExisting, verysync_sidecar::ByteLimit::new(1024).unwrap(), limits(),
        ).await?;
        assert_eq!(empty.outcome, VerifiedUploadOutcome::CurrentMatches, "{empty:?}");
        assert_eq!(std::fs::metadata(profile.join("upload-empty.txt"))?.len(), 0);
        assert_eq!(std::fs::metadata(source)?.len(), 0);
        println!("Verified upload native evidence: one exact write, remote bytes and SHA-256 match, replace match and pre-existing conflict send zero writes, empty file retained");
        Ok(())
    }.await;
    let stopped = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(stopped.tree_stopped && stopped.state_released && !stopped.forced);
    root.close()?;
    verified
}

#[tokio::test]
async fn public_owned_process_failure_retains_partial_download_and_recovers_explicitly(
) -> TestResult {
    check_process_failure(false).await?;
    #[cfg(unix)]
    check_process_failure(true).await?;
    Ok(())
}

async fn observe_download<T>(
    path: &Path,
    total: u64,
    task: &tokio::task::JoinHandle<T>,
) -> TestResult<(std::fs::File, u64)> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            assert!(!task.is_finished(), "download ended before interruption");
            match resource_faults::open_pattern(path) {
                Ok(file) => {
                    let len = file.metadata()?.len();
                    assert!(len < total);
                    if len > 0 {
                        return Ok((file, len));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await?
}

async fn verify_observation(file: std::fs::File, bytes: u64, pattern: &[u8]) -> TestResult {
    let pattern = pattern.to_vec();
    tokio::task::spawn_blocking(move || {
        let (read, _) = resource_faults::verify_reader(file.take(bytes), &pattern, bytes)?;
        assert_eq!(read, bytes);
        Ok(())
    })
    .await?
}

fn assert_removed(path: &Path) -> TestResult {
    assert!(path.parent().unwrap().metadata()?.is_dir());
    assert_eq!(
        std::fs::symlink_metadata(path).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    Ok(())
}

async fn check_process_failure(shared: bool) -> TestResult {
    let root = tempfile::Builder::new().prefix("vpf-").tempdir()?.keep();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
    }
    let state = root.join("core");
    println!("native process fault phase: before_initial_start");
    let start_options = options(&state)?;
    let mut core = ManagedInstance::start(start_options.clone()).await?;
    println!("native process fault phase: initial_ready");
    let identity = core.client().instance().device_id.clone();
    let original_pid = core.process_id();
    let config = std::fs::read(state.join("setting.dat"))?;
    let (profile, volume, _) = mount(&core).await?;
    println!("native process fault phase: native_resources_mounted");
    let source = profile.join("owned-process-source.bin");
    let total = 128 * 1024 * 1024;
    let generated = source.clone();
    let (pattern, expected) =
        tokio::task::spawn_blocking(move || resource_faults::write_pattern(&generated, total))
            .await??;
    println!("native process fault phase: synthetic_source_ready");
    let parent = root.join("output");
    std::fs::create_dir(&parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if shared { 0o755 } else { 0o700 };
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode))?;
    }
    let output = parent.join("interrupted-download.bin");
    let path = volume
        .child(&verysync_sidecar::files::PathSegment::parse("owned-process-source.bin").unwrap())?;
    let client = core.client().clone();
    let destination = output.clone();
    let operation = ResourceTransferOptions::new(
        verysync_sidecar::ByteLimit::new(total).unwrap(),
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
    );
    let limits = operation.clone();
    let download = tokio::spawn(async move {
        client
            .files()
            .download_resource(
                &path,
                &verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(),
                None,
                &limits,
            )
            .await
    });
    let (observer, observed) = observe_download(&output, total, &download).await?;
    let exit = core
        .force_stop(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap())
        .await?;
    assert!(exit.forced && exit.tree_stopped && exit.state_released);
    println!("native process fault phase: actual_owned_force_stop_verified");
    let result = tokio::time::timeout(Duration::from_secs(10), download).await??;
    let error = result.expect_err("interrupted download completed");
    assert!(
        matches!(
            error,
            Error::Transport { .. }
                | Error::PreconditionFailed {
                    condition: verysync_sidecar::operation::Precondition::TransferContract,
                    ..
                }
        ),
        "unexpected interruption: {error:?}"
    );
    verify_observation(observer, observed, &pattern).await?;
    let retained = if shared {
        assert!(matches!(
            error.secondary_error(),
            Some(Error::LocalIo { source, .. }) if source.kind() == std::io::ErrorKind::PermissionDenied
        ));
        let prefix = verify_fault_pattern(&output, &pattern, total).await?;
        assert!((observed..total).contains(&prefix.0));
        Some(prefix)
    } else {
        assert!(error.secondary_error().is_none());
        assert_removed(&output)?;
        None
    };
    assert_eq!(
        verify_fault_pattern(&source, &pattern, total).await?,
        (total, expected)
    );
    assert!(
        std::fs::read(state.join("setting.dat"))? == config,
        "private settings mismatch"
    );
    println!("native process fault phase: before_explicit_restart");
    let refused = core
        .restart(
            None,
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;
    assert_eq!(
        refused.completion(),
        verysync_sidecar::OperationCompletion::GoalNotMet
    );
    assert!(!refused.startup_attempted && refused.transition.is_none());
    core = ManagedInstance::start(start_options).await?;
    println!("native process fault phase: explicit_restart_returned_ready");
    assert_ne!(core.process_id(), original_pid);
    assert_eq!(core.client().system_status().await?.device_id, identity);
    println!("native process fault phase: restarted_identity_verified");
    let (_, volume, _) = mount(&core).await?;
    let recovered = root.join("explicit-recovered-download.bin");
    let receipt = core
        .client()
        .files()
        .download_resource(
            &volume.child(
                &verysync_sidecar::files::PathSegment::parse("owned-process-source.bin").unwrap(),
            )?,
            &verysync_sidecar::LocalAbsolutePath::parse(&recovered).unwrap(),
            None,
            &operation,
        )
        .await?;
    assert_eq!((receipt.bytes, receipt.sha256), (total, expected));
    println!("native process fault phase: recovered_download_receipt_verified");
    assert_eq!(
        verify_fault_pattern(&recovered, &pattern, total).await?,
        (total, expected)
    );
    if let Some(prefix) = retained {
        assert_eq!(
            verify_fault_pattern(&output, &pattern, total).await?,
            prefix
        );
    } else {
        assert_removed(&output)?;
    }
    assert!(
        std::fs::read(state.join("setting.dat"))? == config,
        "private settings mismatch"
    );
    println!("native process fault phase: before_recovered_normal_shutdown");
    let normal = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(
        normal.tree_stopped && normal.state_released && !normal.forced && normal.code == Some(0)
    );
    println!(
        "native process failure recovery evidence: {}",
        serde_json::json!({
        "actual_nonempty_inflight_download":true,"actual_exact_owned_tree_force_stop":true,
        "actual_truncated_connection_is_error":true,"observed_prefix_bytes":observed,"retained_prefix_bytes":retained.map(|p| p.0),
        "cleanup_refused":error.secondary_error().is_some(),"source_bytes":total,
        "actual_source_and_configuration_unchanged":true,"explicit_restart_preserved_identity":true,
        "actual_new_root_process":true,"explicit_new_destination_download_complete_and_hashed":true,
        "old_partial_output_preserved":retained.is_some(),"actual_recovered_normal_tree_exit":true})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}

// Large independent byte oracles must not starve the management HTTP reactor.
async fn verify_fault_pattern(
    path: &Path,
    pattern: &[u8],
    limit: u64,
) -> TestResult<(u64, [u8; 32])> {
    let path = path.to_path_buf();
    let pattern = pattern.to_vec();
    tokio::task::spawn_blocking(move || resource_faults::verify_pattern(&path, &pattern, limit))
        .await?
}

// Archive entry names are native output, never controller filesystem paths.
fn archive_key(path: &Path) -> String {
    path.components()
        .map(|c| {
            c.as_os_str()
                .to_str()
                .expect("synthetic UTF-8 archive component")
        })
        .collect::<Vec<_>>()
        .join("/")
}
fn expected_selected_batch(relative: &Path) -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([
        (
            archive_key(&relative.join("batch").join("first.txt")),
            b"first".to_vec(),
        ),
        (
            archive_key(&relative.join("batch").join("second.txt")),
            b"second".to_vec(),
        ),
    ])
}
fn assert_directory_payloads(actual: BTreeMap<String, Vec<u8>>, relative: &Path) {
    let directory_relative = BTreeMap::from([
        ("first.txt".into(), b"first".to_vec()),
        ("second.txt".into(), b"second".to_vec()),
    ]);
    // The fixed Windows archiver retains volume-relative prefixes; Unix can
    // emit paths relative to the requested directory. Both exact sets contain
    // only the two intended files with all their expected bytes.
    if actual != directory_relative {
        assert_eq!(actual, expected_selected_batch(relative));
    }
}

struct PathExit {
    tree_stopped: bool,
    state_released: bool,
    graceful: bool,
}

fn path_root() -> TestResult<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("vpath-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    // A short canonical sibling of CI's disposable TMPDIR, outside uploaded evidence.
    #[cfg(target_os = "macos")]
    let mut root = builder.tempdir_in("/private/tmp")?;
    #[cfg(not(target_os = "macos"))]
    let mut root = builder.tempdir()?;
    // From startup onward even cancellation must leave unconfirmed state intact.
    root.disable_cleanup(true);
    Ok(root)
}

fn close_path_root(root: tempfile::TempDir, exit: PathExit) -> Result<(), &'static str> {
    if !exit.tree_stopped || !exit.state_released {
        return Err("owned tree or state release unconfirmed");
    }
    if !exit.graceful {
        return Err("normal exit unconfirmed");
    }
    let state = root.path().join("core");
    let lease = state.join(".verysync-sidecar-lease");
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_FLAG_BACKUP_SEMANTICS};
        // Probe delete access without setting a deletion disposition.
        std::fs::OpenOptions::new()
            .access_mode(DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&state)
            .map_err(|_| "path fixture delete access unconfirmed")?;
        options.share_mode(0);
        let capture = state.join(".verysync-sidecar-core.log");
        if capture
            .try_exists()
            .map_err(|_| "path fixture log presence unconfirmed")?
        {
            options
                .open(capture)
                .map_err(|_| "path fixture log release unconfirmed")?;
        }
    }
    let file = options
        .open(lease)
        .map_err(|_| "path fixture lease open failed")?;
    file.try_lock()
        .map_err(|_| "path fixture lease release unconfirmed")?;
    drop(file);
    root.close().map_err(|_| "path fixture removal failed")
}

fn run_path_case<Owner, T>(
    root: tempfile::TempDir,
    start: impl FnOnce(&Path) -> TestResult<Owner>,
    work: impl FnOnce(&Owner, &Path) -> TestResult<T>,
    stop: impl FnOnce(Owner) -> TestResult<PathExit>,
    report_cleanup: impl FnOnce(&'static str),
) -> TestResult<T> {
    #[cfg(unix)]
    let identity = |path: &Path| -> TestResult<_> {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.mode() & 0o777 != 0o700 {
            return Err("expected a private path fixture directory".into());
        }
        Ok((metadata.dev(), metadata.ino(), metadata.uid()))
    };
    #[cfg(unix)]
    let original = identity(root.path())?;
    let owner = start(root.path())?;
    // The owner is never reused for work after unwind, only for shutdown.
    let outcome =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&owner, root.path())));
    let cleanup = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let exit = stop(owner).map_err(|_| "shutdown failed")?;
        #[cfg(unix)]
        if identity(root.path()).ok() != Some(original) {
            return Err("path fixture identity unconfirmed");
        }
        close_path_root(root, exit)
    }))
    .unwrap_or(Err("path cleanup panicked"));
    match (outcome, cleanup) {
        (Ok(result), Ok(())) => result,
        (Ok(Ok(_)), Err(reason)) => Err(reason.into()),
        (Ok(Err(first)), Err(reason)) => Err(format!("{first}; cleanup error: {reason}").into()),
        (Err(payload), cleanup) => {
            if let Err(reason) = cleanup {
                report_cleanup(reason);
            }
            std::panic::resume_unwind(payload)
        }
    }
}

#[test]
fn public_native_paths_match_long_unicode_case_and_link_filesystem_effects() -> TestResult {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let root = path_root()?;
    let evidence = run_path_case(
        root,
        |path| Ok(runtime.block_on(ManagedInstance::start(options(&path.join("core"))?))?),
        |core, path| runtime.block_on(check_native_paths(core, path)),
        |mut core| {
            let exit = runtime.block_on(crate::lifecycle::shutdown(&mut core))?;
            Ok(PathExit {
                tree_stopped: exit.tree_stopped,
                state_released: exit.state_released,
                graceful: !exit.forced && exit.code == Some(0),
            })
        },
        |reason| eprintln!("cleanup error: {reason}"),
    )?;
    println!("native path boundary evidence: {evidence}");
    Ok(())
}

async fn check_native_paths(core: &ManagedInstance, root: &Path) -> TestResult<serde_json::Value> {
    use verysync_sidecar::{
        operation::{ErrorStage, InputIssue},
        LocalAbsolutePath,
    };
    let identity = core.client().instance().device_id.clone();
    let (profile, volume, _) = mount(core).await?;
    let directory = profile.join("paths \u{4e2d}\u{6587} %2e%2e +#");
    std::fs::create_dir(&directory)?;
    let remote = volume.clone().child(
        &verysync_sidecar::files::PathSegment::parse("paths \u{4e2d}\u{6587} %2e%2e +#").unwrap(),
    )?;
    let payload = b"owned native path bytes: Unicode, percent, case and links";
    std::fs::write(directory.join("source.txt"), payload)?;
    let mut long_directory = directory.clone();
    let mut long_remote = remote.clone();
    for index in 0..8 {
        let component = format!("s{index:02}_{}", "x".repeat(40));
        long_directory.push(&component);
        long_remote =
            long_remote.child(&verysync_sidecar::files::PathSegment::parse(&component)?)?;
    }
    std::fs::create_dir_all(&long_directory)?;
    let leaf = "\u{4e2d}\u{6587} %2e%2e +#.txt";
    let long_file = long_directory.join(leaf);
    std::fs::write(&long_file, payload)?;
    let path_units = long_file
        .to_str()
        .ok_or("synthetic UTF-8 path required")?
        .encode_utf16()
        .count();
    assert!(
        path_units > 320,
        "fixture must actually exceed the legacy path length"
    );
    let native_long = core
        .client()
        .files()
        .resource_info(
            &long_remote.child(&verysync_sidecar::files::PathSegment::parse(leaf).unwrap())?,
        )
        .await?;
    assert_eq!(
        native_long.content.as_deref(),
        Some(std::str::from_utf8(payload)?)
    );
    assert_eq!(native_long.size, payload.len() as u64);

    let mut equivalence = Vec::new();
    for (first, second, label) in [
        ("CaseProbe.txt", "caseprobe.txt", "case"),
        ("\u{e9}.txt", "e\u{301}.txt", "unicode_normalization"),
    ] {
        std::fs::write(directory.join(first), b"first independent native file")?;
        let equivalent = match std::fs::read(directory.join(second)) {
            Ok(bytes) => {
                assert_eq!(bytes, b"first independent native file");
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        if !equivalent {
            std::fs::write(directory.join(second), b"second independent native file")?;
        }
        for (name, bytes) in [
            (first, b"first independent native file".as_slice()),
            (
                second,
                if equivalent {
                    b"first independent native file".as_slice()
                } else {
                    b"second independent native file".as_slice()
                },
            ),
        ] {
            let actual = core
                .client()
                .files()
                .resource_info(
                    &remote
                        .clone()
                        .child(&verysync_sidecar::files::PathSegment::parse(name).unwrap())?,
                )
                .await?;
            assert_eq!(actual.content.as_deref(), Some(std::str::from_utf8(bytes)?));
            let expected: String = Sha256::digest(bytes)
                .iter()
                .map(|v| format!("{v:02x}"))
                .collect();
            assert_eq!(
                core.client()
                    .files()
                    .resource_checksum(
                        &remote
                            .clone()
                            .child(&verysync_sidecar::files::PathSegment::parse(name).unwrap())?,
                        ResourceChecksum::Sha256
                    )
                    .await?,
                expected
            );
            assert_eq!(std::fs::read(directory.join(name))?, bytes);
        }
        equivalence.push(
            serde_json::json!({"dimension": label, "native_names_equivalent": equivalent,
            "actual_sdk_content_and_hash_match_native_files": true}),
        );
    }

    let real_parent = root.join("native destination parent");
    let branch = real_parent.join("branch");
    std::fs::create_dir_all(&branch)?;
    let alias = root.join("directory alias");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&branch, &alias)?;
    #[cfg(windows)]
    std::os::windows::fs::symlink_dir(&branch, &alias)?;
    // Construction alone has no client or request to dispatch.
    for (path, expected) in [
        (alias.join("..").join("out"), InputIssue::Format),
        (branch.join(".").join("out"), InputIssue::Format),
        (branch.join("bad\0name"), InputIssue::Forbidden),
    ] {
        let error = LocalAbsolutePath::parse(path).expect_err("invalid local destination");
        assert_eq!(error.stage(), ErrorStage::Validate);
        assert!(matches!(error, Error::InvalidInput { issue, .. } if issue == expected));
    }

    // A syntactically valid destination still cannot cross a linked parent.
    let source = remote
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("source.txt")?)?;
    let transfer = ResourceTransferOptions::new(
        verysync_sidecar::ByteLimit::new(1024)?,
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(20))?,
    );
    let sentinel = branch.join("sentinel");
    std::fs::write(&sentinel, b"untouched")?;
    let via_alias = alias.join("via-alias.txt");
    let error = core
        .client()
        .files()
        .download_resource(
            &source,
            &LocalAbsolutePath::parse(&via_alias)?,
            None,
            &transfer,
        )
        .await
        .expect_err("direct output through linked parent");
    assert!(matches!(error, Error::LocalIo { .. }));
    assert_eq!(error.stage(), ErrorStage::Persist);
    assert_eq!(std::fs::read_link(&alias)?, branch);
    assert_eq!(std::fs::read(&sentinel)?, b"untouched");
    for path in [via_alias, branch.join("via-alias.txt")] {
        assert_eq!(
            std::fs::symlink_metadata(path).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }

    // The same source and options succeed through the real parent.
    let destination = branch.join("received \u{4e8c} %.txt");
    let receipt = core
        .client()
        .files()
        .download_resource(
            &source,
            &LocalAbsolutePath::parse(&destination)?,
            None,
            &transfer,
        )
        .await?;
    assert_eq!(receipt.bytes, payload.len() as u64);
    assert_eq!(receipt.sha256, digest(payload));
    assert_eq!(std::fs::read(&destination)?, payload);
    assert!(!root.join("received \u{4e8c} %.txt").try_exists()?);
    assert!(!real_parent.join("received \u{4e8c} %.txt").try_exists()?);

    // A remote directory alias is interpreted by the target, not normalized
    // using the controller's filesystem syntax.
    let remote_alias = profile.join("resource directory alias");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&directory, &remote_alias)?;
    #[cfg(windows)]
    std::os::windows::fs::symlink_dir(&directory, &remote_alias)?;
    let linked = volume
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("resource directory alias").unwrap())?
        .child(&verysync_sidecar::files::PathSegment::parse("source.txt").unwrap())?;
    assert_eq!(
        core.client()
            .files()
            .resource_info(&linked)
            .await?
            .content
            .as_deref(),
        Some(std::str::from_utf8(payload)?)
    );
    assert_eq!(std::fs::read(remote_alias.join("source.txt"))?, payload);

    #[cfg(unix)]
    let invalid_name = {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(vec![b'n', 0xff])
    };
    #[cfg(windows)]
    let invalid_name = {
        use std::os::windows::ffi::OsStringExt;
        std::ffi::OsString::from_wide(&[b'n' as u16, 0xd800])
    };
    let before = core
        .client()
        .admin()
        .configuration()
        .await?
        .native_document()["folders"]
        .clone();
    assert!(before.is_array());
    let invalid = root.join(&invalid_name);
    let native_encoding_error =
        match std::fs::write(&invalid, b"independent native encoding oracle") {
            Ok(()) => None,
            Err(error) => {
                #[cfg(unix)]
                assert!(matches!(
                    error.raw_os_error(),
                    Some(libc::EINVAL | libc::EILSEQ)
                ));
                #[cfg(windows)]
                assert_eq!(
                    error.raw_os_error(),
                    Some(windows_sys::Win32::Foundation::ERROR_INVALID_NAME as i32)
                );
                Some(
                    error
                        .raw_os_error()
                        .ok_or("native encoding error code missing")?,
                )
            }
        };
    let mut native_destination_name = invalid_name;
    native_destination_name.push("-received");
    let native_destination = root.join(native_destination_name);
    let native_output = core
        .client()
        .files()
        .download_resource(
            &source,
            &LocalAbsolutePath::parse(&native_destination)?,
            None,
            &transfer,
        )
        .await;
    if let Some(expected) = native_encoding_error {
        assert!(matches!(native_output, Err(Error::LocalIo { source, .. }) if source.raw_os_error()==Some(expected)),
            "local native filesystem encoding error must not be converted to a protocol error or replacement filename");
    } else {
        assert_eq!(native_output?.sha256, digest(payload));
        assert_eq!(std::fs::read(&native_destination)?, payload);
        assert_eq!(
            std::fs::read(&invalid)?,
            b"independent native encoding oracle"
        );
    }
    let result = core
        .client()
        .folders()
        .create(
            &CreateFolderOptions::new(
                FolderId::parse("invalid-native-encoding")?,
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(invalid).unwrap()),
            )
            .paused(true),
        )
        .await;
    assert!(matches!(
        result,
        Err(Error::InvalidInput {
            issue: verysync_sidecar::operation::InputIssue::Encoding,
            ..
        })
    ));
    assert!(
        core.client()
            .admin()
            .configuration()
            .await?
            .native_document()["folders"]
            == before,
        "invalid encoding must leave the complete native folder configuration unchanged"
    );
    assert_eq!(core.client().system_status().await?.device_id, identity);
    assert_eq!(std::fs::read(&long_file)?, payload);
    assert_eq!(std::fs::read(directory.join("source.txt"))?, payload);
    Ok(serde_json::json!({
        "actual_long_native_path_utf16_units": path_units, "actual_long_file_content_and_size": true,
        "unicode_percent_space_and_plus_are_literal_data": true, "equivalence": equivalence,
        "invalid_local_components_rejected_before_dispatch": true, "linked_parent_rejected_at_persist": true,
        "canonical_parent_download_matches_native_bytes": true, "other_parent_destination_absent": true,
        "actual_remote_directory_alias_content_matches": true, "local_alias_retained": true,
        "nonrepresentable_native_path_typed_rejection_and_unchanged_registration": true,
        "native_local_destination_encoding_matches_independent_filesystem_oracle": true,
        "native_local_encoding_supported": native_encoding_error.is_none(),
        "synthetic_source_and_received_bytes_retained_until_explicit_cleanup": true,
        "same_identity_and_normal_owned_tree_exit": true, "state_released_and_root_closed": true}))
}

mod path_cleanup {
    use super::*;

    fn fixture() -> TestResult<tempfile::TempDir> {
        let root = path_root()?;
        let state = root.path().join("core");
        std::fs::create_dir(&state)?;
        std::fs::File::create_new(state.join(".verysync-sidecar-lease"))?;
        Ok(root)
    }

    fn stopped((): ()) -> TestResult<PathExit> {
        Ok(PathExit {
            tree_stopped: true,
            state_released: true,
            graceful: true,
        })
    }

    fn abnormal_exit((): ()) -> TestResult<PathExit> {
        Ok(PathExit {
            graceful: false,
            ..stopped(())?
        })
    }

    fn check_retained(path: &Path) -> TestResult {
        assert!(path.is_dir());
        assert!(path.join("core/.verysync-sidecar-lease").is_file());
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn successful_work_requires_confirmed_exit_before_removal() -> TestResult {
        for graceful in [true, false] {
            let root = fixture()?;
            let path = root.path().to_owned();
            let result = run_path_case(
                root,
                |_| Ok(()),
                |_, _| Ok(42),
                |_| {
                    Ok(PathExit {
                        graceful,
                        ..stopped(())?
                    })
                },
                |_| unreachable!(),
            );
            if graceful {
                assert_eq!(result?, 42);
                assert!(!path.try_exists()?);
            } else {
                check_retained(&path)?;
                assert_eq!(result.unwrap_err().to_string(), "normal exit unconfirmed");
            }
        }
        Ok(())
    }

    #[test]
    fn abnormal_exit_preserves_first_error_and_fixture() -> TestResult {
        let root = fixture()?;
        let path = root.path().to_owned();
        let result: TestResult = run_path_case(
            root,
            |_| Ok(()),
            |_, _| Err("first".into()),
            abnormal_exit,
            |_| unreachable!(),
        );
        check_retained(&path)?;
        assert_eq!(
            result.unwrap_err().to_string(),
            "first; cleanup error: normal exit unconfirmed"
        );
        Ok(())
    }

    #[test]
    fn abnormal_exit_reports_cleanup_and_resumes_original_panic() -> TestResult {
        let root = fixture()?;
        let path = root.path().to_owned();
        let mut reported = None;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_path_case(
                root,
                |_| Ok(()),
                |_, _| -> TestResult { std::panic::panic_any(99_u32) },
                abnormal_exit,
                |reason| reported = Some(reason),
            )
        }));
        check_retained(&path)?;
        assert_eq!(reported, Some("normal exit unconfirmed"));
        assert_eq!(result.unwrap_err().downcast_ref::<u32>(), Some(&99));
        Ok(())
    }

    #[test]
    fn unconfirmed_tree_takes_precedence_over_abnormal_exit() -> TestResult {
        let root = fixture()?;
        let path = root.path().to_owned();
        let result = run_path_case(
            root,
            |_| Ok(()),
            |_, _| Ok(()),
            |_| {
                Ok(PathExit {
                    tree_stopped: false,
                    ..abnormal_exit(())?
                })
            },
            |_| unreachable!(),
        );
        check_retained(&path)?;
        assert_eq!(
            result.unwrap_err().to_string(),
            "owned tree or state release unconfirmed"
        );
        Ok(())
    }

    #[test]
    fn error_reclaims_released_root() -> TestResult {
        let root = fixture()?;
        let path = root.path().to_owned();
        let result: TestResult = run_path_case(
            root,
            |_| Ok(()),
            |_, _| Err(std::io::Error::other("controlled").into()),
            stopped,
            |_| unreachable!(),
        );
        assert!(result.unwrap_err().is::<std::io::Error>());
        assert!(!path.try_exists()?);
        Ok(())
    }

    #[test]
    fn unwind_reclaims_released_root() -> TestResult {
        let root = fixture()?;
        let path = root.path().to_owned();
        struct ControlledPanic;
        let result = std::panic::catch_unwind(|| {
            run_path_case(
                root,
                |_| Ok(()),
                |_, _| -> TestResult { std::panic::panic_any(ControlledPanic) },
                stopped,
                |_| unreachable!(),
            )
        });
        assert!(result.unwrap_err().is::<ControlledPanic>());
        assert!(!path.try_exists()?);
        Ok(())
    }

    #[test]
    fn unconfirmed_release_retains_root() -> TestResult {
        for release in [None, Some((false, true)), Some((true, false))] {
            let root = fixture()?;
            let path = root.path().to_owned();
            let result = run_path_case(
                root,
                |_| release.ok_or_else(|| "startup failed before handoff".into()),
                |_, _| Ok(()),
                |(tree_stopped, state_released)| {
                    Ok(PathExit {
                        tree_stopped,
                        state_released,
                        graceful: true,
                    })
                },
                |_| unreachable!(),
            );
            assert!(result.is_err());
            assert!(path.join("core/.verysync-sidecar-lease").is_file());
            std::fs::remove_dir_all(&path)?;
            assert!(!path.try_exists()?);
        }
        Ok(())
    }

    #[test]
    fn work_error_precedes_redacted_shutdown_failure() -> TestResult {
        let root = fixture()?;
        let path = root.path().to_owned();
        let result: TestResult = run_path_case(
            root,
            |_| Ok(()),
            |_, _| Err("first".into()),
            |_| Err("private sentinel".into()),
            |_| unreachable!(),
        );
        let message = result.unwrap_err().to_string();
        assert!(message.starts_with("first") && message.contains("shutdown"));
        assert!(!message.contains("private sentinel"));
        assert!(path.join("core/.verysync-sidecar-lease").is_file());
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn unwind_reports_unconfirmed_release_and_preserves_payload() -> TestResult {
        let root = fixture()?;
        let path = root.path().to_owned();
        struct First;
        let mut reported = None;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_path_case(
                root,
                |_| Ok(()),
                |_, _| -> TestResult { std::panic::panic_any(First) },
                |_| {
                    Ok(PathExit {
                        state_released: false,
                        ..stopped(())?
                    })
                },
                |reason| reported = Some(reason),
            )
        }));
        assert!(result.unwrap_err().is::<First>());
        assert!(reported.is_some_and(|reason| reason.contains("release")));
        assert!(path.join("core/.verysync-sidecar-lease").is_file());
        std::fs::remove_dir_all(path)?;
        Ok(())
    }
}

#[tokio::test]
async fn public_download_streams_full_ranges_and_archives_without_overwriting_outputs() -> TestResult
{
    let root = tempfile::Builder::new().prefix("vfd-").tempdir()?.keep();
    let mut core = ManagedInstance::start(options(&root.join("c"))?).await?;
    let (profile, volume, relative_base) = mount(&core).await?;
    let data: Vec<_> = (0..2 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    std::fs::write(profile.join("payload 二 %.bin"), &data)?;
    std::fs::create_dir(profile.join("batch"))?;
    for (name, bytes) in [
        ("first.txt", b"first".as_slice()),
        ("second.txt", b"second".as_slice()),
    ] {
        std::fs::write(profile.join("batch").join(name), bytes)?;
    }
    let path = volume
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("payload 二 %.bin").unwrap())?;
    let options = ResourceTransferOptions::new(
        verysync_sidecar::ByteLimit::new(4 * 1024 * 1024).unwrap(),
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
    );
    let output = root.join("full.bin");
    let full = core
        .client()
        .files()
        .download_resource(
            &path,
            &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
            None,
            &options,
        )
        .await?;
    assert_eq!(std::fs::read(&output)?, data);
    assert_eq!(full.bytes, data.len() as u64);
    assert_eq!(full.sha256, digest(&data));
    assert!(!format!("{full:?}").contains("payload"));
    assert!(core
        .client()
        .files()
        .download_resource(
            &path,
            &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
            None,
            &options
        )
        .await
        .is_err());
    assert_eq!(std::fs::read(&output)?, data);
    let interval = root.join("range.bin");
    let range = core
        .client()
        .files()
        .download_resource(
            &path,
            &verysync_sidecar::LocalAbsolutePath::parse(&interval).unwrap(),
            Some(ResourceByteRange::new(1023, 65538)?),
            &options,
        )
        .await?;
    assert_eq!(std::fs::read(&interval)?, data[1023..=65538]);
    assert_eq!(range.sha256, digest(&data[1023..=65538]));
    assert_eq!(range.content_range(), Some("bytes 1023-65538/2097152"));
    let bounded = root.join("bounded.bin");
    assert!(core
        .client()
        .files()
        .download_resource(
            &path,
            &verysync_sidecar::LocalAbsolutePath::parse(&bounded).unwrap(),
            None,
            &options
                .clone()
                .max_bytes(verysync_sidecar::ByteLimit::new(1024)?)
        )
        .await
        .is_err());
    assert!(!bounded.exists());
    let missing = root.join("missing.bin");
    assert!(core
        .client()
        .files()
        .download_resource(
            &volume
                .clone()
                .child(&verysync_sidecar::files::PathSegment::parse("missing").unwrap())?,
            &verysync_sidecar::LocalAbsolutePath::parse(&missing).unwrap(),
            None,
            &options
        )
        .await
        .is_err());
    assert!(!missing.exists());
    let directory = volume
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("batch").unwrap())?;
    let archive = root.join("directory.zip");
    let result = core
        .client()
        .files()
        .download_resource_archive(
            &directory,
            ResourceArchiveFormat::Zip,
            &verysync_sidecar::LocalAbsolutePath::parse(&archive).unwrap(),
            &options,
        )
        .await?;
    assert_eq!(result.media_type(), Some("application/zip"));
    assert_directory_payloads(zip_contents(&archive)?, &relative_base);
    let selected = root.join("selected.zip");
    let result = core
        .client()
        .files()
        .download_selected_resources(
            &volume,
            &[
                verysync_sidecar::RelativeSubpath::parse("batch/second.txt").unwrap(),
                verysync_sidecar::RelativeSubpath::parse("batch/first.txt")?,
            ],
            ResourceArchiveFormat::Zip,
            &verysync_sidecar::LocalAbsolutePath::parse(&selected).unwrap(),
            &options,
        )
        .await?;
    assert_eq!(result.sha256, digest(&std::fs::read(&selected)?));
    assert_eq!(
        zip_contents(&selected)?,
        expected_selected_batch(&relative_base)
    );
    let nested = root.join("nested-base.zip");
    core.client()
        .files()
        .download_selected_resources(
            &directory,
            &[
                verysync_sidecar::RelativeSubpath::parse("second.txt").unwrap(),
                verysync_sidecar::RelativeSubpath::parse("first.txt")?,
            ],
            ResourceArchiveFormat::Zip,
            &verysync_sidecar::LocalAbsolutePath::parse(&nested).unwrap(),
            &options,
        )
        .await?;
    assert_eq!(
        zip_contents(&nested)?,
        expected_selected_batch(&relative_base)
    );
    std::fs::write(
        profile.join("literal comma, %.txt"),
        b"comma percent content",
    )?;
    let comma = root.join("comma.zip");
    core.client()
        .files()
        .download_selected_resources(
            &volume,
            &[verysync_sidecar::RelativeSubpath::parse("literal comma, %.txt").unwrap()],
            ResourceArchiveFormat::Zip,
            &verysync_sidecar::LocalAbsolutePath::parse(&comma).unwrap(),
            &options,
        )
        .await?;
    assert_eq!(
        zip_contents(&comma)?,
        BTreeMap::from([(
            archive_key(&relative_base.join("literal comma, %.txt")),
            b"comma percent content".to_vec()
        )])
    );
    for format in [ResourceArchiveFormat::Zip, ResourceArchiveFormat::Tar] {
        let rejected = root.join("file-as-archive.bin");
        assert!(core
            .client()
            .files()
            .download_resource_archive(
                &path,
                format,
                &verysync_sidecar::LocalAbsolutePath::parse(&rejected).unwrap(),
                &options
            )
            .await
            .is_err());
        assert!(!rejected.exists());
    }

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&output, root.join("link"))?;
        assert!(core
            .client()
            .files()
            .download_resource(
                &path,
                &verysync_sidecar::LocalAbsolutePath::parse(root.join("link")).unwrap(),
                None,
                &options
            )
            .await
            .is_err());
        assert_eq!(std::fs::read(&output)?, data);
    }
    assert_eq!(std::fs::read(profile.join("payload 二 %.bin"))?, data);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    std::fs::remove_dir_all(root)?;
    println!(
        "public resource download evidence: {}",
        serde_json::json!({
        "actual_two_mib_stream_exceeds_management_buffer":true,"actual_full_payload_bytes_and_sha256":true,
        "actual_unicode_percent_remote_name":true,"actual_existing_output_retained":true,
        "actual_finite_range_exact_bytes_sha256_and_content_range":true,"actual_preannounced_bound_no_output":true,
        "actual_missing_resource_no_output":true,"actual_directory_zip_members_and_contents":true,
        "actual_selected_zip_members_contents_and_sha256":true,"actual_comma_percent_selection_preserves_filename_and_contents":true,"actual_nested_selection_base_uses_full_volume_relative_paths":true,
        "private_download_debug_redacted":true,"actual_source_bytes_preserved":true,"actual_normal_owned_tree_exit":true})
    );
    Ok(())
}

#[tokio::test]
async fn public_upload_streams_real_inputs_checks_remote_digest_and_controls_replacement(
) -> TestResult {
    let root = tempfile::Builder::new().prefix("vfu-").tempdir()?.keep();
    let mut core = ManagedInstance::start(options(&root.join("c"))?).await?;
    let (profile, volume, _relative_base) = mount(&core).await?;
    let data: Vec<_> = (0..3 * 1024 * 1024)
        .map(|i| ((i * 7) % 251) as u8)
        .collect();
    let input = root.join("input.bin");
    std::fs::write(&input, &data)?;
    let target = volume
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("upload 二 %.bin").unwrap())?;
    let options = ResourceTransferOptions::new(
        verysync_sidecar::ByteLimit::new(4 * 1024 * 1024).unwrap(),
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
    );
    let result = core
        .client()
        .files()
        .upload_resource(
            &target,
            &verysync_sidecar::LocalAbsolutePath::parse(&input).unwrap(),
            ResourceUploadConflict::RejectExisting,
            &options,
        )
        .await?;
    assert_eq!(result.bytes, data.len() as u64);
    assert_eq!(result.sha256, digest(&data));
    assert_eq!(std::fs::read(profile.join("upload 二 %.bin"))?, data);
    let text = root.join("large-text.txt");
    let text_bytes = vec![b'x'; 2 * 1024 * 1024];
    std::fs::write(&text, &text_bytes)?;
    let text_result = core
        .client()
        .files()
        .upload_resource(
            &volume
                .clone()
                .child(&verysync_sidecar::files::PathSegment::parse("large-text.txt").unwrap())?,
            &verysync_sidecar::LocalAbsolutePath::parse(&text).unwrap(),
            ResourceUploadConflict::RejectExisting,
            &options,
        )
        .await?;
    assert_eq!(text_result.sha256, digest(&text_bytes));
    assert_eq!(std::fs::read(profile.join("large-text.txt"))?, text_bytes);
    let replacement = b"explicit synthetic replacement";
    let second = root.join("second.bin");
    std::fs::write(&second, replacement)?;
    assert!(core
        .client()
        .files()
        .upload_resource(
            &target,
            &verysync_sidecar::LocalAbsolutePath::parse(&second).unwrap(),
            ResourceUploadConflict::RejectExisting,
            &options
        )
        .await
        .is_err());
    assert_eq!(std::fs::read(profile.join("upload 二 %.bin"))?, data);
    let replaced = core
        .client()
        .files()
        .upload_resource(
            &target,
            &verysync_sidecar::LocalAbsolutePath::parse(&second).unwrap(),
            ResourceUploadConflict::Replace,
            &options,
        )
        .await?;
    assert_eq!(replaced.sha256, digest(replacement));
    assert_eq!(std::fs::read(profile.join("upload 二 %.bin"))?, replacement);
    let empty = root.join("empty.bin");
    std::fs::write(&empty, [])?;
    let result = core
        .client()
        .files()
        .upload_resource(
            &volume
                .clone()
                .child(&verysync_sidecar::files::PathSegment::parse("empty.bin").unwrap())?,
            &verysync_sidecar::LocalAbsolutePath::parse(&empty).unwrap(),
            ResourceUploadConflict::RejectExisting,
            &options,
        )
        .await?;
    assert_eq!(result.bytes, 0);
    assert_eq!(result.sha256, digest(&[]));
    assert_eq!(std::fs::read(profile.join("empty.bin"))?, Vec::<u8>::new());
    assert!(core
        .client()
        .files()
        .upload_resource(
            &volume
                .clone()
                .child(&verysync_sidecar::files::PathSegment::parse("bounded.bin").unwrap())?,
            &verysync_sidecar::LocalAbsolutePath::parse(&input).unwrap(),
            ResourceUploadConflict::RejectExisting,
            &options
                .clone()
                .max_bytes(verysync_sidecar::ByteLimit::new(1)?)
        )
        .await
        .is_err());
    assert!(!profile.join("bounded.bin").exists());
    assert!(core
        .client()
        .files()
        .upload_resource(
            &target,
            &verysync_sidecar::LocalAbsolutePath::parse(&root).unwrap(),
            ResourceUploadConflict::Replace,
            &options
        )
        .await
        .is_err());
    assert_eq!(std::fs::read(profile.join("upload 二 %.bin"))?, replacement);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&input, root.join("link"))?;
        assert!(core
            .client()
            .files()
            .upload_resource(
                &target,
                &verysync_sidecar::LocalAbsolutePath::parse(root.join("link")).unwrap(),
                ResourceUploadConflict::Replace,
                &options
            )
            .await
            .is_err());
        assert_eq!(std::fs::read(profile.join("upload 二 %.bin"))?, replacement);
    }
    assert_eq!(std::fs::read(&input)?, data);
    assert_eq!(std::fs::read(&second)?, replacement);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    std::fs::remove_dir_all(root)?;
    println!(
        "public resource upload evidence: {}",
        serde_json::json!({
        "actual_three_mib_stream_and_remote_sha256":true,"actual_two_mib_plain_text_and_digest":true,"actual_unicode_percent_target":true,
        "actual_duplicate_refusal_preserves_original_target":true,"actual_explicit_replace_bytes_and_sha256":true,
        "actual_empty_upload_and_digest":true,"actual_byte_bound_rejected_before_target_creation":true,
        "actual_nonregular_input_rejected_preserving_target":true,"actual_all_local_inputs_unchanged":true,
        "actual_normal_owned_tree_exit":true})
    );
    Ok(())
}

#[tokio::test]
async fn public_inflight_cancellation_retains_explicit_partial_outputs_and_owned_core() -> TestResult
{
    use std::io::Write;
    let root = tempfile::Builder::new().prefix("vfc-").tempdir()?.keep();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
    }
    let mut core = ManagedInstance::start(options(&root.join("c"))?).await?;
    let (profile, volume, _relative_base) = mount(&core).await?;
    let block: Vec<_> = (0..65536).map(|i| (i % 251) as u8).collect();
    let source = root.join("large-input.bin");
    let mut file = std::fs::File::create(&source)?;
    for _ in 0..1024 {
        file.write_all(&block)?;
    }
    file.sync_all()?;
    drop(file);
    let total = std::fs::metadata(&source)?.len();
    assert_eq!(total, 64 * 1024 * 1024);
    std::fs::copy(&source, profile.join("large-download.bin"))?;
    let transfer = ResourceTransferOptions::new(
        verysync_sidecar::ByteLimit::new(total).unwrap(),
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
    );
    let path = volume
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("large-download.bin").unwrap())?;
    let output = root.join("partial-download.bin");
    let client = core.client().clone();
    let out = output.clone();
    let opts = transfer.clone();
    let download = tokio::spawn(async move {
        client
            .files()
            .download_resource(
                &path,
                &verysync_sidecar::LocalAbsolutePath::parse(&out).unwrap(),
                None,
                &opts,
            )
            .await
    });
    let (observer, observed) = observe_download(&output, total, &download).await?;
    download.abort();
    assert!(download.await.unwrap_err().is_cancelled());
    verify_observation(observer, observed, &block).await?;
    // A submitted blocking write can still own the file after the join.
    tokio::time::timeout(Duration::from_secs(10), async {
        while output.try_exists()? {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_removed(&output)
    })
    .await??;
    core.client().system_status().await?;
    let target = volume
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("partial-upload.bin").unwrap())?;
    let native = profile.join("partial-upload.bin");
    let client = core.client().clone();
    let input = source.clone();
    let opts = transfer.clone();
    let upload = tokio::spawn(async move {
        client
            .files()
            .upload_resource(
                &target,
                &verysync_sidecar::LocalAbsolutePath::parse(&input).unwrap(),
                ResourceUploadConflict::RejectExisting,
                &opts,
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(meta) = tokio::fs::metadata(&native).await {
                if meta.len() > 0 {
                    assert!(meta.len() < total);
                    break;
                }
            }
            assert!(
                !upload.is_finished(),
                "upload completed before inflight observation"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await?;
    upload.abort();
    assert!(upload.await.unwrap_err().is_cancelled());
    core.client().system_status().await?;
    let replaced_native = profile.join("replace-cancel.bin");
    std::fs::write(&replaced_native, b"previous synthetic target bytes")?;
    let target = volume
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("replace-cancel.bin").unwrap())?;
    let client = core.client().clone();
    let input = source.clone();
    let opts = transfer.clone();
    let replace = tokio::spawn(async move {
        client
            .files()
            .upload_resource(
                &target,
                &verysync_sidecar::LocalAbsolutePath::parse(&input).unwrap(),
                ResourceUploadConflict::Replace,
                &opts,
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(meta) = tokio::fs::metadata(&replaced_native).await {
                if meta.len() > 65536 {
                    assert!(meta.len() < total);
                    break;
                }
            }
            assert!(
                !replace.is_finished(),
                "replacement completed before inflight observation"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await?;
    replace.abort();
    assert!(replace.await.unwrap_err().is_cancelled());
    core.client().system_status().await?;

    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    assert_removed(&output)?;
    let uploaded = match std::fs::read(&native) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let replaced = match std::fs::read(&replaced_native) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    // A native HTTP handler may finish already-received bytes after cancellation.
    // Report retained effects; do not equate future cancellation with rollback.
    if let Some(bytes) = &uploaded {
        assert!(!bytes.is_empty() && bytes.len() <= total as usize);
    }
    for bytes in uploaded.iter().chain(replaced.as_ref()) {
        assert!(bytes
            .iter()
            .enumerate()
            .all(|(i, b)| *b == block[i % block.len()]));
    }
    assert_eq!(
        std::fs::read(&source)?,
        std::fs::read(profile.join("large-download.bin"))?
    );
    let mut file = std::fs::File::open(&source)?;
    let mut read = vec![0; 65536];
    let mut count = 0;
    loop {
        let n = file.read(&mut read)?;
        if n == 0 {
            break;
        }
        assert_eq!(&read[..n], &block[..n]);
        count += n;
    }
    assert_eq!(count as u64, total);
    println!(
        "public resource cancellation evidence: {}",
        serde_json::json!({
        "actual_download_cancel_after_nonempty_inflight_output":true,
        "actual_upload_cancel_after_nonempty_inflight_target":true,
        "actual_all_three_futures_join_as_cancelled":true,"actual_download_partial_retained":false,"actual_upload_effect_reconciled_after_cancel":true,"actual_replace_cancel_after_nonempty_inflight_overwrite":true,"actual_replace_cancel_effect_reconciled_without_fake_rollback":true,
        "actual_retained_outputs_match_source_prefix":true,"actual_sources_complete_and_unchanged":true,
        "actual_client_authentication_survives_all_three_cancels":true,"actual_normal_owned_tree_exit":true,
        "source_bytes":total,"observed_download_bytes":observed,"retained_download_bytes":null,"retained_upload_bytes":uploaded.as_ref().map(Vec::len),"upload_target_state_after_cancel":if uploaded.is_some(){"present"}else{"absent"},"replace_target_state_after_cancel":if replaced.is_some(){"present"}else{"absent"},"retained_replace_bytes":replaced.as_ref().map(Vec::len)})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}

fn zip_contents(path: &Path) -> TestResult<BTreeMap<String, Vec<u8>>> {
    let mut buffer = vec![0; rawzip::RECOMMENDED_BUFFER_SIZE];
    let zip = rawzip::ZipArchive::from_file(std::fs::File::open(path)?, &mut buffer)?;
    let mut entries = zip.entries(&mut buffer);
    let mut result = BTreeMap::new();
    while let Some(member) = entries.next_entry()? {
        if member.is_dir() {
            continue;
        }
        assert!(member.uncompressed_size_hint() < 65536);
        let name = std::str::from_utf8(member.file_path().as_bytes())?.to_owned();
        let entry = zip.get_entry(member.wayfinder())?;
        let mut bytes = Vec::new();
        match member.compression_method() {
            rawzip::CompressionMethod::STORE => {
                entry
                    .verifying_reader(entry.reader())
                    .read_to_end(&mut bytes)?;
            }
            rawzip::CompressionMethod::DEFLATE => {
                entry
                    .verifying_reader(flate2::read::DeflateDecoder::new(entry.reader()))
                    .read_to_end(&mut bytes)?;
            }
            _ => return Err("unexpected synthetic archive encoding".into()),
        }
        assert!(result.insert(name, bytes).is_none());
    }
    Ok(result)
}

#[tokio::test]
async fn public_native_archives_preserve_directory_and_selected_payloads_in_all_seven_formats(
) -> TestResult {
    let root = tempfile::Builder::new().prefix("vfa-").tempdir()?.keep();
    let mut core = ManagedInstance::start(options(&root.join("c"))?).await?;
    let (profile, volume, relative_base) = mount(&core).await?;
    std::fs::create_dir(profile.join("batch"))?;
    for (name, bytes) in [
        ("first.txt", b"first".as_slice()),
        ("second.txt", b"second".as_slice()),
    ] {
        std::fs::write(profile.join("batch").join(name), bytes)?;
    }
    let options = ResourceTransferOptions::new(
        verysync_sidecar::ByteLimit::new(1024 * 1024).unwrap(),
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(20)).unwrap(),
    );
    let selected = [
        verysync_sidecar::RelativeSubpath::parse("batch/second.txt")?,
        verysync_sidecar::RelativeSubpath::parse("batch/first.txt")?,
    ];
    for (name, format) in [
        ("zip", ResourceArchiveFormat::Zip),
        ("tar", ResourceArchiveFormat::Tar),
        ("targz", ResourceArchiveFormat::TarGzip),
        ("tarbz2", ResourceArchiveFormat::TarBzip2),
        ("tarxz", ResourceArchiveFormat::TarXz),
        ("tarlz4", ResourceArchiveFormat::TarLz4),
        ("tarsz", ResourceArchiveFormat::TarSnappy),
    ] {
        let directory = root.join(format!("directory-{name}.bin"));
        let result = core
            .client()
            .files()
            .download_resource_archive(
                &volume
                    .clone()
                    .child(&verysync_sidecar::files::PathSegment::parse("batch").unwrap())?,
                format,
                &verysync_sidecar::LocalAbsolutePath::parse(&directory).unwrap(),
                &options,
            )
            .await?;
        assert_eq!(result.sha256, digest(&std::fs::read(&directory)?));
        assert_directory_payloads(archive_contents(&directory, format)?, &relative_base);
        let output = root.join(format!("selected-{name}.bin"));
        let result = core
            .client()
            .files()
            .download_selected_resources(
                &volume,
                &selected,
                format,
                &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
                &options,
            )
            .await?;
        assert_eq!(result.sha256, digest(&std::fs::read(&output)?));
        assert_eq!(
            archive_contents(&output, format)?,
            expected_selected_batch(&relative_base)
        );
        println!(
            "public resource archive format evidence: {}",
            serde_json::json!({"format":name,"actual_directory_member_contents":true,"actual_selected_member_contents":true,"actual_both_streamed_archive_hashes":true})
        );
    }
    assert_eq!(
        std::fs::read(profile.join("batch").join("first.txt"))?,
        b"first"
    );
    assert_eq!(
        std::fs::read(profile.join("batch").join("second.txt"))?,
        b"second"
    );
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    std::fs::remove_dir_all(root)?;
    println!(
        "public resource archives evidence: {}",
        serde_json::json!({"all_seven_actual_formats_decoded_independently":true,"actual_sources_unchanged":true,"actual_normal_owned_tree_exit":true})
    );
    Ok(())
}

fn archive_contents(
    path: &Path,
    format: ResourceArchiveFormat,
) -> TestResult<BTreeMap<String, Vec<u8>>> {
    if format == ResourceArchiveFormat::Zip {
        return zip_contents(path);
    }
    let file = std::fs::File::open(path)?;
    let reader: Box<dyn Read> = match format {
        ResourceArchiveFormat::Tar => Box::new(file),
        ResourceArchiveFormat::TarGzip => Box::new(flate2::read::GzDecoder::new(file)),
        ResourceArchiveFormat::TarBzip2 => Box::new(bzip2::read::BzDecoder::new(file)),
        ResourceArchiveFormat::TarXz => {
            Box::new(lzma_rust2::XzReader::new_mem_limit(file, true, 65536))
        }
        ResourceArchiveFormat::TarLz4 => Box::new(lz4_flex::frame::FrameDecoder::new(file)),
        ResourceArchiveFormat::TarSnappy => Box::new(snap::read::FrameDecoder::new(file)),
        ResourceArchiveFormat::Zip => unreachable!(),
    };
    // Decode bounded synthetic output only; no archive path is extracted.
    let mut archive = tar::Archive::new(reader.take(1024 * 1024));
    let mut result = BTreeMap::new();
    let mut count = 0;
    for entry in archive.entries()? {
        let mut entry = entry?;
        count += 1;
        assert!(count <= 4);
        if entry.header().entry_type().is_dir() {
            continue;
        }
        assert!(entry.header().entry_type().is_file());
        assert!(entry.size() < 65536);
        let name = entry
            .path()?
            .to_str()
            .ok_or("synthetic archive path encoding")?
            .to_owned();
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        assert!(result.insert(name, bytes).is_none());
    }
    Ok(result)
}

#[path = "common/lifecycle.rs"]
pub mod lifecycle;
