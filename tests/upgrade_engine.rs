//! Real different-version transitions, not same-version reinstall evidence.
#[path = "common/concurrent_http.rs"]
pub mod concurrent_http;
#[path = "common/http_wire.rs"]
pub mod http_wire;
#[path = "common/setting_dat.rs"]
pub mod setting_dat;
pub use http_wire::net as test_net;
#[path = "upgrade_engine/full_index_upgrade_cases.rs"]
mod full_index_upgrade_cases;
#[path = "common/managed_fixture.rs"]
mod managed_fixture;
#[path = "common/preferences.rs"]
pub mod preferences;
#[path = "upgrade_engine/state_copy_retention_native.rs"]
mod state_copy_retention_native;
#[path = "common/upgrade_receipt_native.rs"]
mod upgrade_receipt_native;
#[cfg(windows)]
#[path = "common/windows_cleanup_diagnostic.rs"]
mod windows_cleanup_diagnostic;
#[cfg(windows)]
use windows_cleanup_diagnostic::delete_admission;

use managed_fixture::{options, TestResult};
use std::{path::PathBuf, time::Duration};
use verysync_sidecar::{
    folders::FolderScanPatch, folders::JoinFolderOptions, Error, LocalProgram, ManagedInstance,
    ManagedOptions, VersionCompatibility, VersionPolicy,
};

fn upgrade_source() -> TestResult<LocalProgram> {
    let path = PathBuf::from(
        std::env::var_os("VERYSYNC_TEST_UPGRADE_SOURCE_BINARY")
            .ok_or("explicit older upgrade-source program required")?,
    );
    let hex = std::env::var("VERYSYNC_TEST_UPGRADE_SOURCE_SHA256")?;
    let sha = managed_fixture::fixture_env::decode_sha256(&hex)?;
    Ok(LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(path)?).expected_sha256(sha))
}

fn baseline_asset() -> TestResult<verysync_sidecar::OfficialProgram> {
    use verysync_sidecar::{
        releases::BuildVariant, releases::ProgramArchitecture, releases::ProgramOs,
    };
    let os = match std::env::consts::OS {
        "macos" => ProgramOs::MacOs,
        "windows" => ProgramOs::Windows,
        "linux" => ProgramOs::Linux,
        _ => return Err("unsupported native host".into()),
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => ProgramArchitecture::Amd64,
        "aarch64" => ProgramArchitecture::Arm64,
        _ => return Err("unsupported native architecture".into()),
    };
    verysync_sidecar::releases::official_programs()?
        .into_iter()
        .find(|p| {
            p.target().os() == os
                && p.target().architecture() == arch
                && p.target().variant() == BuildVariant::Standard
        })
        .ok_or_else(|| "fixed native archive missing".into())
}

fn report_cli_io_failure(stage: &'static str, root: &std::path::Path, error: &std::io::Error) {
    eprintln!(
        "owned CLI IO failure: {}",
        serde_json::json!({
            "stage":stage,"kind":format!("{:?}",error.kind()),"os_code":error.raw_os_error()
        })
    );
    #[cfg(not(windows))]
    let _ = root;
    #[cfg(windows)]
    {
        let mut pending = vec![(root.to_owned(), 0usize)];
        let mut checked = 0usize;
        let mut failures = Vec::new();
        while let Some((path, depth)) = pending.pop() {
            if checked == 256 {
                break;
            }
            checked += 1;
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes()
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                != 0
            {
                continue;
            }
            if let Err(error) = delete_admission(&path) {
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default();
                let role = if path == root {
                    "fixture-root"
                } else if name.ends_with(".exe") {
                    "executable"
                } else if name.starts_with(".verysync-sidecar-cli-") {
                    "cli-capture"
                } else if name == ".verysync-sidecar-core.log" {
                    "core-log"
                } else if name == ".verysync-sidecar-lease" || name == "verysync.lock" {
                    "state-lock"
                } else if name.ends_with(".db")
                    || name.ends_with(".db-wal")
                    || name.ends_with(".db-shm")
                {
                    "database"
                } else if metadata.is_dir() {
                    "native-directory"
                } else {
                    "other-native-file"
                };
                failures.push(serde_json::json!({"role":role,"directory":metadata.is_dir(),"os_code":error.raw_os_error(),"readonly":metadata.permissions().readonly()}));
            }
            if metadata.is_dir() && depth < 8 {
                if let Ok(entries) = std::fs::read_dir(&path) {
                    pending.extend(
                        entries
                            .take(256 - checked)
                            .filter_map(Result::ok)
                            .map(|entry| (entry.path(), depth + 1)),
                    );
                }
            }
        }
        eprintln!(
            "owned Windows delete-admission snapshot: {}",
            serde_json::json!({
                "checked":checked,"bounded":256,"remaining":pending.len(),"failures":failures,
                "scope":"read-only handle admission on exact owned fixture; no deletion or retry; no holder identity inferred"
            })
        );
        eprintln!(
            "owned Windows resource-holder snapshot: {}",
            windows_cleanup_diagnostic::snapshot(root)
        );
    }
}

#[cfg(windows)]
#[test]
fn windows_delete_admission_distinguishes_a_real_held_handle_without_removing_data() -> TestResult {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
    let root = tempfile::tempdir()?;
    let file = root.path().join("synthetic.txt");
    std::fs::write(&file, b"retained delete-admission sample")?;
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(&file)?;
    assert_eq!(
        delete_admission(&file).err().and_then(|e| e.raw_os_error()),
        Some(32)
    );
    drop(held);
    delete_admission(&file)?;
    assert_eq!(std::fs::read(&file)?, b"retained delete-admission sample");
    Ok(())
}

#[tokio::test]
async fn kernel_provider_upgrade_replaces_only_the_owned_old_copy() -> TestResult {
    kernel_upgrade(UpgradeRoute::Provider, false).await
}
#[tokio::test]
async fn kernel_streamed_archive_upload_replaces_only_the_owned_old_copy() -> TestResult {
    kernel_upgrade(UpgradeRoute::StreamedArchive, false).await
}
#[tokio::test]
async fn kernel_provider_upgrade_detailed_records_native_application_response() -> TestResult {
    kernel_upgrade(UpgradeRoute::Provider, true).await
}

#[tokio::test]
async fn kernel_streamed_archive_upload_detailed_checks_program_and_acknowledgement() -> TestResult
{
    kernel_upgrade(UpgradeRoute::StreamedArchive, true).await
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[tokio::test]
async fn local_api_provider_upgrade_without_a_license_preserves_owned_identity_and_bytes(
) -> TestResult {
    kernel_upgrade(UpgradeRoute::LocalApi, false).await
}

fn assert_native_upgrade_acknowledgement(
    attempt: &verysync_sidecar::managed::UpgradeOperationResult<()>,
) -> TestResult {
    use verysync_sidecar::{managed::UpgradeDispatch, managed::UpgradeOutcome};
    println!(
        "native modifying HTTP receipt {}",
        serde_json::to_string(&attempt.receipt)?
    );
    if attempt.result.is_ok() {
        assert_eq!(attempt.receipt.outcome(), UpgradeOutcome::Acknowledged);
        assert!(matches!(
            attempt.receipt.dispatch(),
            UpgradeDispatch::Http {
                status: Some(200),
                complete: true
            }
        ));
    }
    Ok(())
}

enum UpgradeRoute {
    Provider,
    StreamedArchive,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    LocalApi,
}

impl UpgradeRoute {
    fn uses_local_api(&self) -> bool {
        match self {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            Self::LocalApi => true,
            Self::Provider | Self::StreamedArchive => false,
        }
    }
}

async fn kernel_upgrade(route: UpgradeRoute, detailed: bool) -> TestResult {
    use sha2::{Digest, Sha256};
    use verysync_sidecar::{
        folders::CreateFolderOptions, local_api::LocalApiClient, local_api::LocalApiConnectOptions,
        managed::ManagedUpgradeChecks, FolderId, ManagementEndpoint,
    };
    use verysync_sidecar::{managed::UpgradeDispatch, managed::UpgradeOutcome};
    let upload = matches!(route, UpgradeRoute::StreamedArchive);
    let use_local_api = route.uses_local_api();
    let root = tempfile::Builder::new().prefix("vku-").tempdir()?.keep();
    let source = upgrade_source()?;
    let program = root.join(source.path().file_name().ok_or("program name missing")?);
    std::fs::copy(source.path(), &program)
        .inspect_err(|e| report_cli_io_failure("kernel-copy-private-old-program", &root, e))?;
    let old_sha: [u8; 32] = Sha256::digest(
        std::fs::read(&program)
            .inspect_err(|e| report_cli_io_failure("kernel-read-owned-program", &root, e))?,
    )
    .into();
    let base = options(&root.join("c"))?;
    let endpoint = if use_local_api {
        let listener = crate::test_net::bind_loopback_excluding_default()?;
        let addr = listener.local_addr()?;
        ManagementEndpoint::http(&format!("http://{addr}/"))?
    } else {
        base.management_endpoint().clone()
    };
    let settings = ManagedOptions::new(
        LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(&program)?)
            .expected_sha256(old_sha),
        verysync_sidecar::LocalAbsolutePath::parse(base.state_directory()).unwrap(),
        if endpoint.socket_path().is_some() {
            verysync_sidecar::managed::ManagedBindTarget::UnixSocket {
                local_api: verysync_sidecar::managed::UnixLocalApiPolicy::Preserve,
            }
        } else {
            verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
                endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(endpoint.clone())?,
                local_api: if use_local_api {
                    verysync_sidecar::managed::HttpLocalApiPolicy::Enable
                } else {
                    verysync_sidecar::managed::HttpLocalApiPolicy::Preserve
                },
            }
        },
    )?
    .version_policy(VersionPolicy::AllowUnverified);
    let mut core = ManagedInstance::start(settings.clone()).await?;
    assert!(
        matches!(core.client().upgrades().query_provider_once(verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap()).await.and_then(|report| report.result),
        Err(Error::Http { response, .. }) if response.status() == 501)
    );
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    let mut core =
        ManagedInstance::start(settings.upgrade_checks(ManagedUpgradeChecks::Manual)).await?;
    let identity = core.client().system_status().await?.device_id;
    assert_eq!(
        core.client().network().network_configuration().await?.extra["autoUpgradeIntervalH"],
        0
    );
    let data = root.join("data");
    std::fs::create_dir(&data)?;
    std::fs::write(data.join("retained.bin"), b"native upgrade retained bytes")?;
    let id = FolderId::parse("native-kernel-upgrade")?;
    core.client()
        .folders()
        .create(&CreateFolderOptions::new(
            id.clone(),
            verysync_sidecar::TargetPath::local(
                verysync_sidecar::LocalAbsolutePath::parse(&data).unwrap(),
            ),
        ))
        .await?;
    core.client()
        .sync()
        .update_scan_configuration(
            &id,
            &FolderScanPatch::default()
                .watcher(false)
                .rescan_interval_seconds(0)
                .disable_initial_scan(true),
        )
        .await?;
    core.client().folders().request_scan(&id).await?;
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if core.client().folders().status(&id).await?.local_files == Some(1) {
                return Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??;
    let before = core.client().folders().get(&id).await?;
    let local = if use_local_api {
        assert!(core
            .client()
            .admin()
            .license_status()
            .await?
            .licenses()
            .is_none());
        let connected = LocalApiClient::connect(
            LocalApiConnectOptions::new(endpoint.clone())?
                .version_policy(VersionPolicy::AllowUnverified)
                .expected_device_id(identity.clone()),
        )
        .await;
        let client = match connected {
            Ok(client) => client,
            Err(error) => {
                let exit = crate::lifecycle::shutdown(&mut core).await?;
                assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
                eprintln!("fixed old-version Local-API admission rejected: {error:?}");
                return Err(error.into());
            }
        };
        assert_eq!(client.version().await?.version, "v2.33.1");
        assert_eq!(client.system_status().await?.device_id, identity);
        println!("native Local-API upgrade input: v2.33.1, owned identity, license absent");
        Some(client)
    } else {
        None
    };
    if !upload {
        let provider_started = std::time::Instant::now();
        eprintln!("provider-check-begin management_request_deadline_s=10 initial_retry_count=0");
        let provider_result = if detailed {
            let attempt = core
                .client()
                .upgrades()
                .query_provider_once(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
                )
                .await?;
            println!(
                "native provider check receipt {}",
                serde_json::to_string(&attempt.receipt)?
            );
            if attempt.result.is_ok() {
                assert_eq!(attempt.receipt.outcome(), UpgradeOutcome::Queried);
                assert!(matches!(
                    attempt.receipt.dispatch(),
                    UpgradeDispatch::Http {
                        status: Some(200),
                        complete: true
                    }
                ));
            } else if matches!(attempt.result, Err(Error::UpgradeReleaseUnavailable { .. })) {
                assert_eq!(
                    attempt.receipt.outcome(),
                    UpgradeOutcome::ReleaseUnavailable
                );
                assert!(matches!(
                    attempt.receipt.dispatch(),
                    UpgradeDispatch::Http {
                        status: Some(500),
                        complete: true
                    }
                ));
            }
            attempt.result
        } else {
            core.client()
                .upgrades()
                .query_provider_once(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                )
                .await
                .and_then(|report| report.result)
        }
        .inspect_err(|error| {
            if let Error::Http { response, .. }
            | Error::UpgradeReleaseUnavailable { response, .. } = error
            {
                report_upgrade_diagnostic("provider-check", response.body_bytes());
            }
        });
        let outcome = match &provider_result {
            Ok(_) => "response",
            Err(Error::Timeout { .. }) => "management_deadline",
            Err(Error::UpgradeReleaseUnavailable { .. }) => "no_matching_release",
            Err(Error::Http { .. }) => "native_http_error",
            Err(_) => "other_error",
        };
        eprintln!(
            "provider-check-end elapsed_ms={} outcome={outcome}",
            provider_started.elapsed().as_millis()
        );
        match provider_result {
            Ok(checked) => {
                assert_eq!(checked.running, "v2.33.1");
                assert_eq!(
                    checked.latest, "v2.33.2",
                    "provider changed: no unpinned program may be fetched"
                );
                assert!(checked.newer && !checked.major_newer);
            }
            Err(Error::UpgradeReleaseUnavailable { .. }) => {
                assert_eq!(
                    (std::env::consts::OS, std::env::consts::ARCH),
                    ("windows", "aarch64")
                );
                let config = crate::setting_dat::bytes(base.state_directory())?;
                let release_unavailable = if detailed {
                    let attempt = core
                        .client()
                        .upgrades()
                        .request_provider_upgrade(
                            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
                        )
                        .await?;
                    assert_eq!(
                        attempt.receipt.outcome(),
                        UpgradeOutcome::ReleaseUnavailable
                    );
                    assert!(matches!(
                        attempt.receipt.dispatch(),
                        UpgradeDispatch::Http {
                            status: Some(500),
                            complete: true
                        }
                    ));
                    println!(
                        "native provider no-matching-release receipt {}",
                        serde_json::to_string(&attempt.receipt)?
                    );
                    attempt.result
                } else {
                    core.client()
                        .upgrades()
                        .request_provider_upgrade(
                            verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(
                                30,
                            ))
                            .unwrap(),
                        )
                        .await
                        .and_then(|report| report.result)
                };
                assert!(matches!(
                    release_unavailable,
                    Err(Error::UpgradeReleaseUnavailable { .. })
                ));
                assert_eq!(
                    Sha256::digest(std::fs::read(&program).inspect_err(|e| {
                        report_cli_io_failure("kernel-read-owned-program", &root, e)
                    })?)
                    .as_slice(),
                    old_sha
                );
                assert!(
                    crate::setting_dat::bytes(base.state_directory())? == config,
                    "private setting.dat changed unexpectedly"
                );
                assert_eq!(core.client().system_status().await?.device_id, identity);
                assert_eq!(core.client().version().await?.version, "v2.33.1");
                assert_eq!(
                    core.client().folders().status(&id).await?.local_files,
                    Some(1)
                );
                assert_eq!(
                    std::fs::read(data.join("retained.bin"))?,
                    b"native upgrade retained bytes"
                );
                let exit = crate::lifecycle::shutdown(&mut core).await?;
                assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
                std::fs::remove_dir_all(&root).inspect_err(|e| {
                    report_cli_io_failure("kernel-remove-fixture-after-normal-exit", &root, e)
                })?;
                println!(
                    "public provider release absence evidence: {}",
                    serde_json::json!({
                    "actual_get_reports_typed_no_matching_release":true,"actual_post_reports_typed_no_matching_release":true,
                    "actual_executable_sha_and_configuration_unchanged":true,"actual_old_version_and_identity_retained":true,
                    "actual_folder_index_and_sample_bytes_retained":true,"actual_normal_owned_tree_exit":true,
                    "positive_provider_upgrade":"pending","manual_upload_case":"separate_required_case"})
                );
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
    }

    let result = if let Some(client) = &local {
        client.request_server_selected_upgrade().await.map(|ack| {
            assert_eq!(ack.response.status(), 200);
            assert!(ack.restart_acknowledged);
            println!(
                "native Local-API upgrade acknowledgement: status={} restarting={}",
                ack.response.status(),
                ack.restart_acknowledged
            );
        })
    } else if upload {
        let invalid = root.join("bad.zip");
        std::fs::write(&invalid, b"invalid archive")?;
        assert!(matches!(
            core.client()
                .upgrades()
                .upload_archive(
                    verysync_sidecar::LocalAbsolutePath::parse(&invalid).unwrap(),
                    &baseline_asset()?,
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap()
                )
                .await
                .and_then(|report| report.result),
            Err(Error::InvalidArtifact { .. })
        ));
        assert_eq!(
            Sha256::digest(
                std::fs::read(&program).inspect_err(|e| report_cli_io_failure(
                    "kernel-read-owned-program",
                    &root,
                    e
                ))?,
            )
            .as_slice(),
            old_sha
        );
        let archive = PathBuf::from(
            std::env::var_os("VERYSYNC_TEST_ARCHIVE").ok_or("fixed local archive required")?,
        );
        let program = baseline_asset()?;
        if detailed {
            let attempt = core
                .client()
                .upgrades()
                .upload_archive(
                    verysync_sidecar::LocalAbsolutePath::parse(archive).unwrap(),
                    &program,
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
                )
                .await?;
            assert_native_upgrade_acknowledgement(&attempt)?;
            attempt.result
        } else {
            core.client()
                .upgrades()
                .upload_archive(
                    verysync_sidecar::LocalAbsolutePath::parse(archive).unwrap(),
                    &program,
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap(),
                )
                .await
                .and_then(|report| report.result)
        }
    } else if detailed {
        let attempt = core
            .client()
            .upgrades()
            .request_provider_upgrade(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
            )
            .await?;
        assert_native_upgrade_acknowledgement(&attempt)?;
        attempt.result
    } else {
        core.client()
            .upgrades()
            .request_provider_upgrade(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            )
            .await
            .and_then(|report| report.result)
    };
    if let Err(e) = &result {
        let mut detail = format!("{e:?}");
        if let Error::MutationOutcomeUnknown { source, .. } = e {
            if let Error::InvalidResponse {
                response: Some(response),
                ..
            }
            | Error::Http { response, .. } = source.as_ref()
            {
                detail.push_str(&format!(
                    " status={} body={:?}",
                    response.status(),
                    response.body_bytes()
                ));
            }
        }
        std::fs::write(root.join("upgrade-response.txt"), &detail)?;
        eprintln!("Native upgrade response requires inspection of private task-owned diagnostics.");
    }
    let exit = tokio::time::timeout(Duration::from_secs(20), core.wait_for_exit()).await??;
    println!("Native kernel upgrade exit code {:?}", exit.code);
    assert!(exit.tree_stopped && !exit.forced);
    let new_sha: [u8; 32] = Sha256::digest(
        std::fs::read(&program)
            .inspect_err(|e| report_cli_io_failure("kernel-read-owned-program", &root, e))?,
    )
    .into();
    assert_ne!(new_sha, old_sha);
    assert_eq!(
        new_sha,
        Sha256::digest(std::fs::read(base.program().path()).inspect_err(|e| {
            report_cli_io_failure("kernel-read-fixed-baseline-program", &root, e)
        })?)
        .as_slice()
    );
    core.restart(
        Some(
            LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(&program)?)
                .expected_sha256(new_sha),
        ),
        verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(35)).unwrap(),
        ),
    )
    .await?
    .transition
    .expect("authenticated restart");
    assert_eq!(core.program_info().version, "v2.33.2");
    assert_eq!(core.client().system_status().await?.device_id, identity);
    assert_eq!(
        core.client().folders().status(&id).await?.local_files,
        Some(1)
    );
    if use_local_api {
        let current = LocalApiClient::connect(
            LocalApiConnectOptions::new(endpoint)?.expected_device_id(identity.clone()),
        )
        .await?;
        assert_eq!(current.version().await?.version, "v2.33.2");
        assert_eq!(current.system_status().await?.device_id, identity);
        assert!(core
            .client()
            .admin()
            .license_status()
            .await?
            .licenses()
            .is_none());
    }
    let after = core.client().folders().get(&id).await?;
    assert_eq!(before.id, after.id);
    for field in ["secretKey", "readOnlySecret", "readWriteSecret"] {
        assert_eq!(before.extra.get(field), after.extra.get(field));
    }
    assert_eq!(
        std::fs::read(data.join("retained.bin"))?,
        b"native upgrade retained bytes"
    );
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    result?;
    std::fs::remove_dir_all(&root).inspect_err(|e| {
        report_cli_io_failure("kernel-remove-fixture-after-normal-exit", &root, e)
    })?;
    println!(
        "public native kernel upgrade evidence: {}",
        serde_json::json!({"mode":if use_local_api { "local_api_provider" } else if upload { "streamed_archive" } else { "provider" },
        "actual_local_api_without_license_before_and_after":if use_local_api { Some(true) } else { None },
        "default_check_rejected_without_program_change":true,"manual_periodic_checks_disabled":true,
        "actual_explicit_mode_prerequisites_checked":true,"actual_old_program_normally_stopped":true,
        "actual_owned_program_replaced_with_fixed_baseline_sha":true,"actual_new_version_authenticated":true,
        "actual_identity_and_folder_keys_preserved":true,"actual_old_index_loaded_without_initial_scan":true,
        "actual_sample_bytes_preserved":true,"actual_new_tree_normally_stopped":true})
    );
    Ok(())
}

#[tokio::test]
async fn offline_backup_restore_preserves_old_index_and_rejects_corruption() -> TestResult {
    use verysync_sidecar::{
        folders::CreateFolderOptions, folders::FolderPatch, managed::StateBackupOptions, FolderId,
    };
    let root = tempfile::Builder::new().prefix("vub-").tempdir()?.keep();
    let settings = options(&root.join("c"))?;
    let mut core = ManagedInstance::start(settings.clone()).await?;
    let identity = core.client().instance().device_id.clone();
    let id = FolderId::parse("state-backup-index")?;
    let data = root.join("data");
    std::fs::create_dir(&data)?;
    std::fs::write(data.join("retained.bin"), b"retained snapshot sample")?;
    core.client()
        .folders()
        .create(
            &CreateFolderOptions::new(
                id.clone(),
                verysync_sidecar::TargetPath::local(
                    verysync_sidecar::LocalAbsolutePath::parse(&data).unwrap(),
                ),
            )
            .label("before snapshot"),
        )
        .await?;
    core.client()
        .sync()
        .update_scan_configuration(
            &id,
            &FolderScanPatch::default()
                .watcher(false)
                .rescan_interval_seconds(0)
                .disable_initial_scan(true),
        )
        .await?;
    core.client().folders().request_scan(&id).await?;
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if core.client().folders().status(&id).await?.local_files == Some(1) {
                return Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??;
    let active = root.join("active-rejected");
    assert!(core
        .backup_state(StateBackupOptions::new(
            verysync_sidecar::LocalAbsolutePath::parse(&active).unwrap()
        )?)
        .await
        .is_err());
    assert!(!active.exists());
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    assert!(core
        .backup_state(
            StateBackupOptions::new(
                verysync_sidecar::LocalAbsolutePath::parse(root.join("too-small")).unwrap()
            )?
            .max_total_bytes(verysync_sidecar::ByteLimit::new(1).unwrap())
        )
        .await
        .is_err());
    let backup = core
        .backup_state(StateBackupOptions::new(
            verysync_sidecar::LocalAbsolutePath::parse(root.join("backup")).unwrap(),
        )?)
        .await?;
    assert!(backup.info().file_count >= 5 && backup.info().total_bytes > 0);
    assert_eq!(backup.info().device_id, identity);
    assert!(!format!("{backup:?}").contains(root.to_str().unwrap()));
    assert!(verysync_sidecar::managed::StateBackup::open(
        verysync_sidecar::LocalAbsolutePath::parse(backup.directory()).unwrap(),
        [0; 32],
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap()
    )
    .await
    .is_err());
    let backup = verysync_sidecar::managed::StateBackup::open(
        verysync_sidecar::LocalAbsolutePath::parse(backup.directory()).unwrap(),
        backup.info().manifest_sha256,
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
    )
    .await?;
    crate::lifecycle::restart(&mut core).await?;
    core.client()
        .folders()
        .update(&id, &FolderPatch::default().label("after snapshot"))
        .await?;
    std::fs::write(
        data.join("later.bin"),
        b"later data remains outside the state snapshot",
    )?;
    core.client().folders().request_scan(&id).await?;
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if core.client().folders().status(&id).await?.local_files == Some(2) {
                return Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??;
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    let restored = backup
        .restore_to(
            verysync_sidecar::LocalAbsolutePath::parse(root.join("restored")).unwrap(),
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
        )
        .await?;
    assert!(backup
        .restore_to(
            verysync_sidecar::LocalAbsolutePath::parse(&restored).unwrap(),
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap()
        )
        .await
        .is_err());
    let new_settings = ManagedOptions::new(
        settings.program().clone(),
        verysync_sidecar::LocalAbsolutePath::parse(&restored).unwrap(),
        crate::test_net::managed_bind_target(&restored, options(&restored)?.management_endpoint())?,
    )?;
    let mut restored_core = ManagedInstance::start(new_settings).await?;
    assert_eq!(
        restored_core.client().system_status().await?.device_id,
        identity
    );
    assert_eq!(
        restored_core.client().folders().get(&id).await?.label,
        "before snapshot"
    );
    assert_eq!(
        restored_core
            .client()
            .folders()
            .status(&id)
            .await?
            .local_files,
        Some(1)
    );
    assert_eq!(
        std::fs::read(data.join("retained.bin"))?,
        b"retained snapshot sample"
    );
    assert_eq!(
        std::fs::read(data.join("later.bin"))?,
        b"later data remains outside the state snapshot"
    );
    let exit = crate::lifecycle::shutdown(&mut restored_core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    std::fs::write(
        backup.directory().join("data").join("cert.pem"),
        b"corrupt snapshot certificate",
    )?;
    let rejected = root.join("corrupt-rejected");
    assert!(backup
        .restore_to(
            verysync_sidecar::LocalAbsolutePath::parse(&rejected).unwrap(),
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap()
        )
        .await
        .is_err());
    assert!(!rejected.join(".verysync-sidecar-state").exists());
    std::fs::write(
        rejected.join(".verysync-sidecar-state"),
        b"verysync-sidecar private state v1\n",
    )?;
    assert!(matches!(
        ManagedInstance::start(options(&rejected)?)
            .await
            .map_err(verysync_sidecar::Error::from),
        Err(Error::UnmanagedState { .. })
    ));
    std::fs::remove_dir_all(root)?;
    println!(
        "public offline state backup evidence: {}",
        serde_json::json!({
            "active_core_backup_rejected_before_destination_creation":true,"explicit_byte_bound_rejected":true,
            "actual_complete_private_state_snapshot":true,"actual_device_identity_in_snapshot":true,
            "original_state_changed_after_snapshot":true,"restore_requires_new_destination":true,
            "actual_restored_core_authenticates_same_identity":true,"actual_old_configuration_restored":true,
            "actual_old_sqlite_index_restored_without_initial_scan":true,
            "synced_data_not_rolled_back_or_deleted_by_state_restore":true,
            "corrupt_file_rejected_before_state_admission":true,"all_actual_normal_tree_exits":true
        ,"pinned_manifest_reopens_without_prior_handle":true,"wrong_manifest_hash_rejected":true,
        "incomplete_restore_rejected_even_with_valid_state_marker":true
        })
    );
    Ok(())
}

#[tokio::test]
async fn failed_program_selection_stays_selected_until_explicit_reselection() -> TestResult {
    let root = tempfile::Builder::new().prefix("vuf-").tempdir()?.keep();
    let settings = options(&root.join("c"))?;
    let mut core = ManagedInstance::start(settings.clone()).await?;
    let original = core.program_info().clone();
    let identity = core.client().instance().device_id.clone();
    let config = crate::setting_dat::bytes(core.state_directory())?;
    let rejected_path = root.join(
        settings
            .program()
            .path()
            .file_name()
            .ok_or("program name missing")?,
    );
    std::fs::copy(settings.program().path(), &rejected_path)?;
    let rejected = LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(&rejected_path)?)
        .expected_sha256([0; 32]);
    let error = core
        .restart(
            Some(rejected),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?
        .startup_error
        .expect("rejected program");
    assert!(matches!(error, Error::InvalidArtifact { .. }));
    let exit = core.wait_for_exit().await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    assert_eq!(core.selected_program().path(), rejected_path);
    assert_eq!(core.program_info(), &original);
    assert!(matches!(
        core.restart(
            None,
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap()
            )
        )
        .await?
        .startup_error,
        Some(Error::InvalidArtifact { .. })
    ));
    assert_eq!(core.selected_program().path(), rejected_path);
    assert!(
        crate::setting_dat::bytes(core.state_directory())? == config,
        "private setting.dat changed unexpectedly"
    );
    let transition = core
        .restart(
            Some(settings.program().clone()),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?
        .transition
        .expect("authenticated restart");
    assert!(transition.previous_exit.tree_stopped && !transition.previous_exit.forced);
    assert_eq!(core.client().system_status().await?.device_id, identity);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    std::fs::remove_dir_all(root)?;
    println!(
        "public failed program selection evidence: {}",
        serde_json::json!({
            "old_tree_normally_stopped_before_rejection":true,"wrong_program_hash_is_rejected":true,
            "failed_selection_retained":true,"plain_retry_does_not_restore_previous_program":true,
            "last_ready_program_information_retained":true,"rejected_attempts_preserve_configuration_bytes":true,
            "explicit_reselection_restores_authenticated_readiness":true,"actual_identity_retained":true,
            "actual_final_normal_tree_exit":true
        })
    );
    Ok(())
}

#[tokio::test]
async fn actual_2331_to_baseline_switch_preserves_index_identity_and_credentials() -> TestResult {
    let root = tempfile::Builder::new().prefix("vug-").tempdir()?.keep();
    let base = options(&root.join("c"))?;
    let old = ManagedOptions::new(
        upgrade_source()?,
        verysync_sidecar::LocalAbsolutePath::parse(base.state_directory()).unwrap(),
        crate::test_net::managed_bind_target(base.state_directory(), base.management_endpoint())?,
    )?
    .startup_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap());
    let rejection = ManagedInstance::start(old.clone())
        .await
        .map_err(verysync_sidecar::Error::from)
        .unwrap_err();
    assert!(matches!(rejection, Error::InvalidArtifact { .. }));
    for name in ["setting.dat", "key.pem", "cert.pem"] {
        assert!(!base.state_directory().join(name).exists());
    }
    let old = old.version_policy(VersionPolicy::AllowUnverified);
    let mut core = ManagedInstance::start(old.clone()).await?;
    assert_eq!(core.program_info().version, "v2.33.1");
    assert_eq!(
        core.client().instance().compatibility,
        VersionCompatibility::Unverified
    );
    assert_eq!(
        old.connect_existing().await?.instance().version.version,
        "v2.33.1"
    );
    let identity = core.client().instance().device_id.clone();
    let old_program = core.program_info().clone();
    let keys = core.client().folders().generate_share().await?;
    let rw = core
        .client()
        .folders()
        .validate_share_key(&keys.read_write_key)
        .await?;
    let data = root.join("data");
    std::fs::create_dir(&data)?;
    let samples = [
        ("first.bin", b"old-index first synthetic bytes".as_slice()),
        ("second.bin", b"old-index second synthetic bytes".as_slice()),
    ];
    for (name, bytes) in samples {
        std::fs::write(data.join(name), bytes)?;
    }
    let folder = core
        .client()
        .folders()
        .join(
            &JoinFolderOptions::new(
                rw,
                verysync_sidecar::TargetPath::local(
                    verysync_sidecar::LocalAbsolutePath::parse(&data).unwrap(),
                ),
            )
            .paused(true),
        )
        .await?;
    core.client()
        .sync()
        .update_scan_configuration(
            &folder.configuration.id,
            &FolderScanPatch::default()
                .watcher(false)
                .rescan_interval_seconds(0)
                .disable_initial_scan(true),
        )
        .await?;
    core.client()
        .folders()
        .set_paused(&folder.configuration.id, false)
        .await?;
    core.client()
        .folders()
        .request_scan(&folder.configuration.id)
        .await?;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let s = core
                .client()
                .folders()
                .status(&folder.configuration.id)
                .await?;
            if s.local_files == Some(2)
                && s.state == Some(verysync_sidecar::folders::FolderState::Idle)
            {
                return Ok::<_, Error>(s);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??;
    let before = core
        .client()
        .folders()
        .get(&folder.configuration.id)
        .await?;
    assert!(before
        .extra
        .get("secretKey")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.is_empty()));
    let old_config = crate::setting_dat::read(base.state_directory())?;
    let db = std::fs::read(base.state_directory().join("index-v2").join("main.db"))?;
    assert!(db.starts_with(b"SQLite format 3\0"));
    let stopped = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(stopped.tree_stopped && !stopped.forced && stopped.code == Some(0));
    let saved_old = core
        .backup_state(verysync_sidecar::managed::StateBackupOptions::new(
            verysync_sidecar::LocalAbsolutePath::parse(root.join("before-upgrade")).unwrap(),
        )?)
        .await?;
    assert_eq!(saved_old.info().source_program.version, "v2.33.1");
    let transition = core
        .restart(
            Some(base.program().clone()),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(45)).unwrap(),
            ),
        )
        .await?
        .transition
        .expect("authenticated restart");
    assert!(
        transition.previous_exit.tree_stopped
            && !transition.previous_exit.forced
            && transition.previous_exit.code == Some(0)
    );
    assert_eq!(transition.previous_program, old_program);
    assert_eq!(transition.current_program, core.program_info().clone());
    assert_eq!(core.program_info().version, "v2.33.2");
    assert_eq!(
        core.client().instance().compatibility,
        VersionCompatibility::ValidatedBaseline
    );
    assert_eq!(core.client().system_status().await?.device_id, identity);
    let after = core
        .client()
        .folders()
        .get(&folder.configuration.id)
        .await?;
    assert_eq!(before.id, after.id);
    for field in ["secretKey", "readOnlySecret", "readWriteSecret"] {
        assert!(before.extra.get(field) == after.extra.get(field));
    }
    let new_config = crate::setting_dat::read(base.state_directory())?;
    for field in ["3", "4", "6"] {
        assert!(old_config["4"][field] == new_config["4"][field]);
    }
    let status = core
        .client()
        .folders()
        .status(&folder.configuration.id)
        .await?;
    assert_eq!(status.local_files, Some(2));
    assert_eq!(
        status.local_bytes,
        Some(samples.iter().map(|(_, b)| b.len() as u64).sum())
    );
    let scan = core
        .client()
        .sync()
        .folder_scan_configuration(&folder.configuration.id)
        .await?;
    assert!(
        scan.disable_initial_scan && !scan.watcher_enabled && scan.rescan_interval_seconds == 0
    );
    for (name, bytes) in samples {
        assert_eq!(std::fs::read(data.join(name))?, bytes);
    }
    core.client()
        .folders()
        .update(
            &folder.configuration.id,
            &verysync_sidecar::folders::FolderPatch::default().label("after upgrade candidate"),
        )
        .await?;
    std::fs::write(
        data.join("after-upgrade.bin"),
        b"newer generation data remains",
    )?;
    core.client()
        .folders()
        .request_scan(&folder.configuration.id)
        .await?;
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if core
                .client()
                .folders()
                .status(&folder.configuration.id)
                .await?
                .local_files
                == Some(3)
            {
                return Ok::<_, Error>(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??;
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    let restored = saved_old
        .restore_to(
            verysync_sidecar::LocalAbsolutePath::parse(root.join("rollback")).unwrap(),
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
        )
        .await?;
    let endpoint = options(&restored)?.management_endpoint().clone();
    let restored_options = ManagedOptions::new(
        upgrade_source()?,
        verysync_sidecar::LocalAbsolutePath::parse(&restored).unwrap(),
        crate::test_net::managed_bind_target(&restored, &endpoint)?,
    )?
    .version_policy(VersionPolicy::AllowUnverified);
    let mut old_again = ManagedInstance::start(restored_options).await?;
    assert_eq!(old_again.program_info().version, "v2.33.1");
    assert_eq!(
        old_again.client().system_status().await?.device_id,
        identity
    );
    let rolled = old_again
        .client()
        .folders()
        .get(&folder.configuration.id)
        .await?;
    assert_eq!(rolled.label, before.label);
    assert_eq!(
        old_again
            .client()
            .folders()
            .status(&folder.configuration.id)
            .await?
            .local_files,
        Some(2)
    );
    for field in ["secretKey", "readOnlySecret", "readWriteSecret"] {
        assert!(rolled.extra.get(field) == before.extra.get(field));
    }
    let rolled_config = crate::setting_dat::read(&restored)?;
    for field in ["3", "4", "6"] {
        assert!(rolled_config["4"][field] == old_config["4"][field]);
    }
    assert_eq!(
        std::fs::read(data.join("after-upgrade.bin"))?,
        b"newer generation data remains"
    );
    for (name, bytes) in samples {
        assert_eq!(std::fs::read(data.join(name))?, bytes);
    }
    let exit = crate::lifecycle::shutdown(&mut old_again).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    std::fs::remove_dir_all(root)?;
    println!(
        "public different-version switch evidence: {}",
        serde_json::json!({
            "default_rejects_old_program_before_identity_generation":true,
            "explicit_unverified_policy_starts_actual_2331":true,"explicit_existing_connection_uses_same_policy":true,
            "actual_old_sqlite_index_populated":true,"actual_old_tree_normally_stopped":true,
            "actual_new_2332_program_and_management_version":true,"actual_same_device_identity":true,
            "actual_same_folder_id_and_sharing_keys":true,"actual_same_api_and_gui_authentication":true,
            "actual_old_database_file_counts_loaded_without_initial_scan":true,
            "actual_scan_policy_and_complete_sample_bytes_retained":true,"actual_new_tree_normally_stopped":true,
            "actual_saved_clean_old_state_before_upgrade":true,"actual_new_version_state_changed_after_upgrade":true,
            "actual_restore_uses_snapshot_instead_of_database_downgrade":true,
            "actual_rollback_runs_pinned_2331_and_same_identity":true,
            "actual_old_index_and_configuration_restored_after_upgrade":true,
            "actual_rollback_sharing_and_auth_material_preserved":true,
            "later_synced_data_preserved_outside_restored_state":true,
            "actual_restored_old_tree_normally_stopped":true
        })
    );
    Ok(())
}

#[tokio::test]
async fn stopped_owner_cli_checks_and_upgrades_the_dedicated_program() -> TestResult {
    stopped_cli_upgrade(false).await
}

#[tokio::test]
async fn stopped_owner_cli_detailed_records_check_provider_and_url_exits() -> TestResult {
    stopped_cli_upgrade(true).await
}

async fn stopped_cli_upgrade(detailed: bool) -> TestResult {
    use sha2::{Digest, Sha256};
    use verysync_sidecar::managed::KernelUpgradeCommand;
    use verysync_sidecar::{managed::UpgradeDispatch, managed::UpgradeOutcome};
    for provider in [false, true] {
        let root = tempfile::Builder::new().prefix("vcl-").tempdir()?.keep();
        let old = upgrade_source()?;
        let program = root.join(old.path().file_name().ok_or("program name missing")?);
        std::fs::copy(old.path(), &program)?;
        let old_sha: [u8; 32] = Sha256::digest(std::fs::read(&program)?).into();
        let base = options(&root.join("c"))?;
        let settings = ManagedOptions::new(
            LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(&program)?)
                .expected_sha256(old_sha),
            verysync_sidecar::LocalAbsolutePath::parse(base.state_directory()).unwrap(),
            crate::test_net::managed_bind_target(
                base.state_directory(),
                base.management_endpoint(),
            )?,
        )?
        .version_policy(VersionPolicy::AllowUnverified);
        let mut core = ManagedInstance::start(settings).await?;
        let identity = core.client().system_status().await?.device_id;
        assert!(core
            .run_cli_upgrade(
                KernelUpgradeCommand::Check,
                None,
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(20)).unwrap()
            )
            .await
            .and_then(|report| report.result)
            .is_err());
        let exit = crate::lifecycle::shutdown(&mut core).await?;
        assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
        let check = if detailed {
            let attempt = core
                .run_cli_upgrade(
                    KernelUpgradeCommand::Check,
                    None,
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(20)).unwrap(),
                )
                .await?;
            let exit = attempt.result?;
            assert_eq!(
                attempt.receipt.dispatch(),
                UpgradeDispatch::CliExited {
                    code: exit.code,
                    tree_stopped: true,
                }
            );
            assert_eq!(
                attempt.receipt.outcome(),
                if exit.release_unavailable {
                    UpgradeOutcome::ReleaseUnavailable
                } else {
                    UpgradeOutcome::Queried
                }
            );
            println!(
                "native stopped CLI query receipt {}",
                serde_json::to_string(&attempt.receipt)?
            );
            exit
        } else {
            core.run_cli_upgrade(
                KernelUpgradeCommand::Check,
                None,
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(20)).unwrap(),
            )
            .await
            .and_then(|report| report.result)?
        };
        report_upgrade_diagnostic("cli-check", check.diagnostic.body_bytes());
        eprintln!(
            "native CLI upgrade check: code={:?} output_bytes={}",
            check.code,
            check.diagnostic.body_bytes().len()
        );
        assert!(check.tree_stopped);
        assert_eq!(
            check.code,
            Some(if check.release_unavailable { 1 } else { 0 })
        );
        if check.release_unavailable {
            assert_eq!(
                (std::env::consts::OS, std::env::consts::ARCH),
                ("windows", "aarch64")
            );
        }
        assert_eq!(Sha256::digest(std::fs::read(&program)?).as_slice(), old_sha);
        crate::lifecycle::restart(&mut core).await?;
        let exit = crate::lifecycle::shutdown(&mut core).await?;
        assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
        let unchanged_config = crate::setting_dat::bytes(base.state_directory())?;
        let command = if provider {
            KernelUpgradeCommand::Provider
        } else {
            let mut url = baseline_asset()?.download_url().clone();
            url.set_scheme("http")
                .map_err(|_| "cannot select explicit local test archive source")?;
            KernelUpgradeCommand::FromUrl(verysync_sidecar::admin::HttpUrl::parse(url.as_str())?)
        };
        let upgrade_started = std::time::Instant::now();
        let upgraded = if detailed {
            let attempt = core
                .run_cli_upgrade(
                    command,
                    None,
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
                )
                .await?;
            let exit = attempt.result?;
            assert_eq!(
                attempt.receipt.dispatch(),
                UpgradeDispatch::CliExited {
                    code: exit.code,
                    tree_stopped: true,
                }
            );
            assert_eq!(
                attempt.receipt.outcome(),
                if exit.release_unavailable {
                    UpgradeOutcome::ReleaseUnavailable
                } else if exit.code == Some(0) {
                    UpgradeOutcome::Acknowledged
                } else {
                    UpgradeOutcome::Unknown
                }
            );
            println!(
                "native stopped CLI modifying receipt {}",
                serde_json::to_string(&attempt.receipt)?
            );
            exit
        } else {
            core.run_cli_upgrade(
                command,
                None,
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
            )
            .await
            .and_then(|report| report.result)?
        };
        report_upgrade_diagnostic("cli-upgrade", upgraded.diagnostic.body_bytes());
        std::fs::write(
            root.join("cli-upgrade-output.bin"),
            upgraded.diagnostic.body_bytes(),
        )?;
        eprintln!(
            "native CLI upgrade outcome: provider={provider} code={:?} output_bytes={}",
            upgraded.code,
            upgraded.diagnostic.body_bytes().len()
        );
        if provider && upgraded.release_unavailable {
            assert_eq!(
                (std::env::consts::OS, std::env::consts::ARCH),
                ("windows", "aarch64")
            );
            assert_eq!(upgraded.code, Some(1));
            assert!(upgraded.tree_stopped);
            assert_eq!(Sha256::digest(std::fs::read(&program)?).as_slice(), old_sha);
            assert!(
                crate::setting_dat::bytes(base.state_directory())? == unchanged_config,
                "private setting.dat changed unexpectedly"
            );
            crate::lifecycle::restart(&mut core).await?;
            assert_eq!(core.program_info().version, "v2.33.1");
            assert_eq!(core.client().system_status().await?.device_id, identity);
            let exit = crate::lifecycle::shutdown(&mut core).await?;
            assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
            std::fs::remove_dir_all(root)?;
            println!(
                "public CLI provider release absence evidence: {}",
                serde_json::json!({
                "actual_cli_reports_known_missing_release_and_exit1":true,"actual_cli_containment_stopped":true,
                "actual_old_program_sha_and_configuration_retained":true,"actual_old_version_identity_restarts":true,
                "actual_normal_owned_tree_exit":true,"positive_provider_upgrade":"pending"})
            );
            continue;
        }
        if upgraded.code != Some(if provider { 4 } else { 0 }) {
            let elapsed_ms = upgrade_started.elapsed().as_millis();
            let program_match = match std::fs::read(&program).map(Sha256::digest) {
                Err(_) => "unreadable",
                Ok(hash) if hash.as_slice() == old_sha => "old",
                Ok(hash) => match std::fs::read(base.program().path()).map(Sha256::digest) {
                    Err(_) => "unreadable",
                    Ok(target) if hash == target => "target",
                    Ok(_) => "other",
                },
            };
            eprintln!(
                "CLI upgrade program_match={program_match} tree_stopped={} elapsed_ms={elapsed_ms}",
                upgraded.tree_stopped
            );
        }
        assert!(!upgraded.release_unavailable);
        assert!(upgraded.tree_stopped);
        assert_eq!(upgraded.code, Some(if provider { 4 } else { 0 }));
        let actual: [u8; 32] = Sha256::digest(
            std::fs::read(&program)
                .inspect_err(|e| report_cli_io_failure("read-replaced-program", &root, e))?,
        )
        .into();
        assert_ne!(actual, old_sha);
        assert_eq!(
            actual,
            Sha256::digest(
                std::fs::read(base.program().path()).inspect_err(|e| report_cli_io_failure(
                    "read-fixed-baseline-program",
                    &root,
                    e
                ))?
            )
            .as_slice()
        );
        core.restart(
            Some(
                LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(&program)?)
                    .expected_sha256(actual),
            ),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(35)).unwrap(),
            ),
        )
        .await?
        .transition
        .expect("authenticated restart");
        assert_eq!(core.program_info().version, "v2.33.2");
        assert_eq!(core.client().system_status().await?.device_id, identity);
        let exit = crate::lifecycle::shutdown(&mut core).await?;
        assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
        std::fs::remove_dir_all(&root).inspect_err(|e| {
            report_cli_io_failure("remove-fixture-after-upgraded-normal-exit", &root, e)
        })?;
        println!(
            "public CLI upgrade evidence: {}",
            serde_json::json!({"mode":if provider { "provider" } else { "archive_url" },
            "actual_running_owner_rejected":true,"actual_old_tree_normally_stopped":true,
            "actual_cli_check_exit_and_exact_program_unchanged":true,"actual_cli_upgrade_containment_stopped":true,
            "actual_program_replaced_with_fixed_baseline_sha":true,"actual_new_version_authenticated":true,
            "actual_same_device_identity":true,"actual_new_tree_normally_stopped":true})
        );
    }
    Ok(())
}

async fn copying_partial(path: &std::path::Path, full: u64) -> TestResult {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match std::fs::metadata(path) {
                Ok(m) if m.len() > 0 && m.len() < full => {
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
                }
                Ok(m) if m.len() >= full => {
                    return Err("copy completed before the cancellation observation".into())
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await?
}
async fn released_copy_lease(path: &std::path::Path) -> TestResult {
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)?;
            match file.try_lock() {
                Ok(()) => return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(()),
                Err(std::fs::TryLockError::WouldBlock) => {}
                Err(e) => return Err(e.into()),
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?
}
#[tokio::test]
async fn cancelled_copies_release_real_leases_and_never_admit_partial_state() -> TestResult {
    use verysync_sidecar::{managed::StateBackup, managed::StateBackupOptions};
    let root = tempfile::Builder::new().prefix("vbc-").tempdir()?.keep();
    let settings = options(&root.join("c"))?;
    let mut core = ManagedInstance::start(settings.clone()).await?;
    let identity = core.client().system_status().await?.device_id;
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    let name = "bounded-cancellation-sample.bin";
    let bytes = 128 * 1024 * 1024;
    let file = std::fs::File::create(settings.state_directory().join(name))?;
    file.set_len(bytes)?;
    drop(file);
    let partial = root.join("partial-backup");
    let partial_file = partial.join("data").join(name);
    let mut pending = Box::pin(core.backup_state(StateBackupOptions::new(
        verysync_sidecar::LocalAbsolutePath::parse(&partial).unwrap(),
    )?));
    tokio::select! {
        result=&mut pending => { result?; return Err("backup completed before cancellation".into()); },
        observed=copying_partial(&partial_file,bytes) => { observed?; }
    }
    drop(pending);
    released_copy_lease(&settings.state_directory().join(".verysync-sidecar-lease")).await?;
    assert!(partial.join(".snapshot-incomplete").is_file());
    assert!(!partial.join("manifest.json").exists());
    assert!(StateBackup::open(
        verysync_sidecar::LocalAbsolutePath::parse(&partial).unwrap(),
        [0; 32],
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap()
    )
    .await
    .is_err());
    crate::lifecycle::restart(&mut core).await?;
    assert_eq!(core.client().system_status().await?.device_id, identity);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    let backup = core
        .backup_state(StateBackupOptions::new(
            verysync_sidecar::LocalAbsolutePath::parse(root.join("complete")).unwrap(),
        )?)
        .await?;
    let destination = root.join("partial-restore");
    let restored_file = destination.join(name);
    let mut pending = Box::pin(backup.restore_to(
        verysync_sidecar::LocalAbsolutePath::parse(&destination).unwrap(),
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
    ));
    tokio::select! {
        result=&mut pending => { result?; return Err("restore completed before cancellation".into()); },
        observed=copying_partial(&restored_file,bytes) => { observed?; }
    }
    drop(pending);
    released_copy_lease(&destination.join(".verysync-sidecar-lease")).await?;
    assert!(destination
        .join(".verysync-sidecar-restore-incomplete")
        .is_file());
    assert!(!destination.join(".verysync-sidecar-state").exists());
    std::fs::write(
        destination.join(".verysync-sidecar-state"),
        b"verysync-sidecar private state v1\n",
    )?;
    assert!(matches!(
        ManagedInstance::start(options(&destination)?)
            .await
            .map_err(verysync_sidecar::Error::from),
        Err(Error::UnmanagedState { .. })
    ));
    assert_eq!(
        std::fs::metadata(settings.state_directory().join(name))?.len(),
        bytes
    );
    std::fs::remove_dir_all(root)?;
    println!(
        "public cancelled copy evidence: {}",
        serde_json::json!({
        "actual_backup_cancelled_after_nonempty_partial_copy":true,"actual_source_lease_released_after_cancellation":true,
        "actual_incomplete_backup_rejected":true,"actual_source_restarts_with_same_identity":true,
        "actual_restore_cancelled_after_nonempty_partial_copy":true,"actual_destination_lease_released_after_cancellation":true,
        "actual_incomplete_restore_rejected_even_with_admission_marker":true,"actual_source_content_preserved":true})
    );
    Ok(())
}

async fn exact_program_pids(program: &std::path::Path) -> TestResult<Vec<u32>> {
    let program = program.to_owned();
    tokio::task::spawn_blocking(move || {
        let python = crate::test_scripts::python();
        let output = std::process::Command::new(python)
            .arg(crate::test_scripts::directory().join("verify-owned-processes.py"))
            .arg("list-owned-processes")
            .env("VERYSYNC_TEST_BINARY", program)
            .output()?;
        if !output.status.success() {
            return Err("exact test-program inventory failed".into());
        }
        let parsed: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        parsed["pids"]
            .as_array()
            .ok_or("exact inventory missing PIDs")?
            .iter()
            .map(|v| {
                v.as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n > 0)
                    .ok_or_else(|| "invalid exact PID".into())
            })
            .collect::<TestResult<Vec<u32>>>()
    })
    .await?
}
#[tokio::test]
async fn cancelled_new_version_start_retains_selection_and_releases_exact_tree() -> TestResult {
    use sha2::{Digest, Sha256};
    use verysync_sidecar::managed::StateBackupOptions;
    let root = tempfile::Builder::new().prefix("vsc-").tempdir()?.keep();
    let next = root.join(
        upgrade_source()?
            .path()
            .file_name()
            .ok_or("program basename missing")?,
    );
    let base = options(&root.join("c"))?;
    std::fs::copy(base.program().path(), &next)?;
    let next_sha: [u8; 32] = Sha256::digest(std::fs::read(&next)?).into();
    // Use the private state socket on Unix, avoiding a port handoff during startup.
    let endpoint = base.management_endpoint().clone();
    #[cfg(windows)]
    let address = endpoint
        .http_url()
        .ok_or("missing HTTP endpoint")?
        .socket_addrs(|| None)?
        .into_iter()
        .next()
        .ok_or("missing loopback address")?;
    let settings = ManagedOptions::new(
        upgrade_source()?,
        verysync_sidecar::LocalAbsolutePath::parse(base.state_directory()).unwrap(),
        crate::test_net::managed_bind_target(base.state_directory(), &endpoint)?,
    )?
    .version_policy(VersionPolicy::AllowUnverified);
    let mut core = ManagedInstance::start(settings).await?;
    let identity = core.client().system_status().await?.device_id;
    let old_info = core.program_info().clone();
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    std::fs::remove_file(base.state_directory().join(".verysync-sidecar-core.log"))?;
    #[cfg(windows)]
    let blocker = std::net::TcpListener::bind(address)?;
    #[cfg(unix)]
    let blocker = base.state_directory().join("gui.sock");
    #[cfg(unix)]
    {
        std::fs::create_dir(&blocker)?;
        std::fs::write(blocker.join("busy"), [])?;
    }
    let selected = LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(&next)?)
        .expected_sha256(next_sha);
    let mut pending = Box::pin(core.restart(
        Some(selected),
        verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
        ),
    ));
    tokio::select! {
        outcome=&mut pending=>{ outcome?.transition.expect("authenticated restart"); return Err("new version became ready before cancellation".into()); },
        observed=async {
            tokio::time::timeout(Duration::from_secs(15),async { loop {
                if base.state_directory().join(".verysync-sidecar-core.log").exists()&&!exact_program_pids(&next).await?.is_empty() {
                    return Ok::<_,Box<dyn std::error::Error+Send+Sync>>(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }}).await?
        }=>{ observed?; }
    }
    drop(pending);
    assert_eq!(core.selected_program().path(), next);
    assert_eq!(core.program_info(), &old_info);
    assert!(core
        .backup_state(StateBackupOptions::new(
            verysync_sidecar::LocalAbsolutePath::parse(root.join("unsafe-backup")).unwrap()
        )?)
        .await
        .is_err());
    assert!(!root.join("unsafe-backup").exists());
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            if exact_program_pids(&next).await?.is_empty() {
                return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    released_copy_lease(&base.state_directory().join(".verysync-sidecar-lease")).await?;
    #[cfg(unix)]
    {
        std::fs::remove_file(blocker.join("busy"))?;
        std::fs::remove_dir(&blocker)?;
    }
    drop(blocker);
    core.restart(
        None,
        verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(35)).unwrap(),
        ),
    )
    .await?
    .transition
    .expect("restart must reach authenticated readiness");
    assert_eq!(core.program_info().version, "v2.33.2");
    assert_eq!(core.client().system_status().await?.device_id, identity);
    assert_eq!(Sha256::digest(std::fs::read(&next)?).as_slice(), next_sha);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    assert!(exact_program_pids(&next).await?.is_empty());
    std::fs::remove_dir_all(root)?;
    println!(
        "public cancelled version switch evidence: {}",
        serde_json::json!({
        "actual_new_core_created_before_cancelled_readiness":true,"actual_new_selection_retained_after_cancel":true,
        "actual_last_ready_metadata_retained_separately":true,"actual_unknown_generation_backup_refused":true,
        "actual_exact_new_program_tree_and_state_lease_released":true,
        "explicit_retry_starts_new_version_with_same_identity":true,"actual_program_bytes_preserved":true,
        "actual_recovered_new_tree_normally_stopped":true})
    );
    Ok(())
}

async fn bounded_request_head(stream: &mut tokio::net::TcpStream) -> TestResult<String> {
    Ok(crate::http_wire::exact_headers(stream, 16384).await?)
}
#[tokio::test]
async fn cancelled_cli_download_stops_exact_helper_without_program_or_state_replacement(
) -> TestResult {
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use verysync_sidecar::managed::KernelUpgradeCommand;
    let root = tempfile::Builder::new().prefix("vcc-").tempdir()?.keep();
    let old = upgrade_source()?;
    let program = root.join(old.path().file_name().ok_or("program basename missing")?);
    std::fs::copy(old.path(), &program).inspect_err(|e| {
        eprintln!(
            "cancelled CLI IO stage: copy-private-program kind={:?} code={:?}",
            e.kind(),
            e.raw_os_error()
        )
    })?;
    let sha: [u8; 32] = Sha256::digest(std::fs::read(&program).inspect_err(|e| {
        eprintln!(
            "cancelled CLI IO stage: read-private-program kind={:?} code={:?}",
            e.kind(),
            e.raw_os_error()
        )
    })?)
    .into();
    let base = options(&root.join("c"))?;
    let settings = ManagedOptions::new(
        LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(&program)?)
            .expected_sha256(sha),
        verysync_sidecar::LocalAbsolutePath::parse(base.state_directory()).unwrap(),
        crate::test_net::managed_bind_target(base.state_directory(), base.management_endpoint())?,
    )?
    .version_policy(VersionPolicy::AllowUnverified);
    let mut core = ManagedInstance::start(settings).await?;
    let identity = core.client().system_status().await?.device_id;
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    let config = crate::setting_dat::bytes(base.state_directory()).inspect_err(|e| {
        eprintln!(
            "cancelled CLI IO stage: read-private-setting kind={:?} code={:?}",
            e.kind(),
            e.raw_os_error()
        )
    })?;
    let listener = crate::http_wire::bind().await?;
    let archive_name = baseline_asset()?.archive_filename().to_owned();
    let url = url::Url::parse(&format!(
        "http://{}/{}",
        listener.local_addr()?,
        archive_name
    ))?;
    let archive =
        std::fs::read(std::env::var_os("VERYSYNC_TEST_ARCHIVE").ok_or("fixed archive required")?)?;
    assert_eq!(archive.len() as u64, baseline_asset()?.archive_bytes());
    let (started, ready) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        assert!(bounded_request_head(&mut stream)
            .await?
            .starts_with(&format!("GET /{archive_name} ")));
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    archive.len()
                )
                .as_bytes(),
            )
            .await?;
        stream.write_all(&archive[..65536]).await?;
        stream.flush().await?;
        let _ = started.send(());
        let mut byte = [0];
        match tokio::time::timeout(Duration::from_secs(12), stream.read(&mut byte)).await? {
            Ok(0) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {}
            _ => return Err("cancelled CLI did not close its actual archive connection".into()),
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });
    let mut pending = Box::pin(core.run_cli_upgrade(
        KernelUpgradeCommand::FromUrl(verysync_sidecar::admin::HttpUrl::parse(url.as_str())?),
        None,
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
    ));
    tokio::select! {result=&mut pending=>{result?.result?;return Err("CLI ended before partial-download cancellation".into());},observed=ready=>{observed?;}}
    assert!(!exact_program_pids(&program).await?.is_empty());
    drop(pending);
    server.await??;
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            if exact_program_pids(&program).await?.is_empty() {
                return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    released_copy_lease(&base.state_directory().join(".verysync-sidecar-lease"))
        .await
        .inspect_err(|_| eprintln!("cancelled CLI IO stage: await-real-copy-lease-release"))?;
    assert_eq!(
        Sha256::digest(std::fs::read(&program).inspect_err(|e| eprintln!(
            "cancelled CLI IO stage: read-private-program kind={:?} code={:?}",
            e.kind(),
            e.raw_os_error()
        ))?)
        .as_slice(),
        sha
    );
    assert!(
        crate::setting_dat::bytes(base.state_directory()).inspect_err(|e| eprintln!(
            "cancelled CLI IO stage: read-private-setting kind={:?} code={:?}",
            e.kind(),
            e.raw_os_error()
        ))? == config,
        "private setting.dat changed unexpectedly"
    );
    crate::lifecycle::restart(&mut core).await?;
    assert_eq!(core.program_info().version, "v2.33.1");
    assert_eq!(core.client().system_status().await?.device_id, identity);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    std::fs::remove_dir_all(root).inspect_err(|e| {
        eprintln!(
            "cancelled CLI IO stage: remove-private-root-after-normal-exit kind={:?} code={:?}",
            e.kind(),
            e.raw_os_error()
        )
    })?;
    println!(
        "public cancelled CLI upgrade evidence: {}",
        serde_json::json!({
        "actual_cli_running_after_partial_archive_delivery":true,"actual_archive_connection_closed_after_cancel":true,
        "actual_exact_cli_tree_and_state_lease_released":true,"actual_old_program_sha_and_configuration_retained":true,
        "actual_explicit_old_version_restart_and_identity":true,"actual_final_normal_tree_exit":true})
    );
    Ok(())
}

#[tokio::test]
async fn cancelled_streamed_upload_ends_actual_partial_request_without_program_replacement(
) -> TestResult {
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use verysync_sidecar::{ApiKey, Client, ConnectOptions, ManagementEndpoint};
    let root = tempfile::Builder::new().prefix("vcu-").tempdir()?.keep();
    let old = upgrade_source()?;
    let program = root.join(old.path().file_name().ok_or("program basename missing")?);
    std::fs::copy(old.path(), &program)?;
    let sha: [u8; 32] = Sha256::digest(std::fs::read(&program)?).into();
    let reservation = crate::test_net::bind_loopback_excluding_default()?;
    let address = reservation.local_addr()?;
    drop(reservation);
    let base = options(&root.join("c"))?;
    let settings = ManagedOptions::new(
        LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(&program)?)
            .expected_sha256(sha),
        verysync_sidecar::LocalAbsolutePath::parse(base.state_directory()).unwrap(),
        verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
            endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(ManagementEndpoint::http(
                &format!("http://{address}/"),
            )?)
            .unwrap(),
            local_api: verysync_sidecar::managed::HttpLocalApiPolicy::Preserve,
        },
    )?
    .version_policy(VersionPolicy::AllowUnverified);
    let mut core = ManagedInstance::start(settings).await?;
    let identity = core.client().system_status().await?.device_id;
    let config = crate::setting_dat::bytes(base.state_directory())?;
    let value = rmpv::decode::read_value(&mut std::io::Cursor::new(&config))?;
    let key = ApiKey::new(crate::setting_dat::credential(&value)?)?;
    let listener = crate::http_wire::bind().await?;
    let endpoint = ManagementEndpoint::http(&format!("http://{}/", listener.local_addr()?))?;
    let (started, ready) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut started = Some(started);
        for _ in 0..4 {
            let (mut client, _) = listener.accept().await?;
            let head = bounded_request_head(&mut client).await?;
            let upload = head.starts_with("POST /rest/system/upgrade/upload ");
            let rewritten = head
                .lines()
                .filter(|line| {
                    !line.is_empty() && !line.to_ascii_lowercase().starts_with("connection:")
                })
                .collect::<Vec<_>>()
                .join("\r\n")
                + "\r\nConnection: close\r\n\r\n";
            let mut upstream = tokio::net::TcpStream::connect(address).await?;
            upstream.write_all(rewritten.as_bytes()).await?;
            if upload {
                let mut buffer = [0; 65536];
                client.read_exact(&mut buffer).await?;
                upstream.write_all(&buffer).await?;
                let _ = started.take().ok_or("duplicate upload")?.send(());
                let drained = tokio::time::timeout(Duration::from_secs(10), async {
                    let mut total = 65536;
                    loop {
                        match client.read(&mut buffer).await {
                            Ok(0) => {
                                return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(total)
                            }
                            Ok(n) => {
                                total += n;
                                if total > 8 * 1024 * 1024 {
                                    return Err(
                                        "cancelled uploader kept sending the full body".into()
                                    );
                                }
                            }
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::ConnectionReset
                                        | std::io::ErrorKind::ConnectionAborted
                                ) =>
                            {
                                return Ok(total)
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                })
                .await??;
                assert!(drained < 8 * 1024 * 1024);
                drop(upstream);
            } else {
                tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
            }
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });
    let client = Client::connect(
        ConnectOptions::new(endpoint, key)
            .expected_device_id(identity.clone())
            .version_policy(VersionPolicy::AllowUnverified),
    )
    .await?;
    let asset = baseline_asset()?;
    let archive =
        PathBuf::from(std::env::var_os("VERYSYNC_TEST_ARCHIVE").ok_or("fixed archive required")?);
    let mut pending = Box::pin(client.upgrades().upload_archive(
        verysync_sidecar::LocalAbsolutePath::parse(archive).unwrap(),
        &asset,
        verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
    ));
    tokio::select! {result=&mut pending=>{result?.result?;return Err("upload ended before partial-request cancellation".into());},observed=ready=>{observed?;}}
    drop(pending);
    server.await??;
    assert_eq!(Sha256::digest(std::fs::read(&program)?).as_slice(), sha);
    assert!(
        crate::setting_dat::bytes(base.state_directory())? == config,
        "private setting.dat changed unexpectedly"
    );
    assert_eq!(core.client().system_status().await?.device_id, identity);
    assert_eq!(core.client().version().await?.version, "v2.33.1");
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    std::fs::remove_dir_all(root)?;
    println!(
        "public cancelled HTTP upgrade evidence: {}",
        serde_json::json!({
        "actual_authenticated_upload_reaches_real_kernel_with_partial_body":true,
        "actual_client_connection_ends_after_future_cancellation":true,"actual_incomplete_archive_never_fully_forwarded":true,
        "actual_program_sha_and_configuration_preserved":true,"actual_old_version_identity_still_authenticated":true,
        "actual_final_normal_tree_exit":true})
    );
    Ok(())
}

fn report_upgrade_diagnostic(stage: &str, bytes: &[u8]) {
    use sha2::{Digest, Sha256};
    let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    let categories: [(&str, &[&str]); 15] = [
        (
            "certificate",
            &["x509", "certificate", "certgetcertificatechain"],
        ),
        ("dns", &["no such host", "lookup ", "name resolution"]),
        ("tls", &["tls:", "handshake", "ssl"]),
        ("http_forbidden", &["403", "forbidden"]),
        ("timeout", &["timeout", "deadline exceeded"]),
        (
            "release_selection",
            &[
                "couldn't find a release to download",
                "no version",
                "no release",
                "not found",
                "no asset",
                "unsupported platform",
            ],
        ),
        (
            "connection",
            &["connectex", "connection refused", "network is unreachable"],
        ),
        ("proxy", &["proxyconnect", "proxy error"]),
        ("json", &["invalid character", "json:", "unmarshal"]),
        (
            "sharing_violation",
            &[
                "being used by another process",
                "sharing violation",
                "text file busy",
                "etxbsy",
            ],
        ),
        (
            "access_denied",
            &[
                "access is denied",
                "permission denied",
                "operation not permitted",
            ],
        ),
        (
            "rename_replace",
            &["rename ", "movefileex", "replacefile", "failed to replace"],
        ),
        (
            "zip_format",
            &[
                "zip:",
                "not a valid zip file",
                "unexpected eof",
                "corrupt zip",
            ],
        ),
        (
            "checksum_mismatch",
            &["checksum", "sha256", "signature", "verify"],
        ),
        (
            "no_space",
            &["no space left on device", "disk full", "not enough space"],
        ),
    ];
    let tags = categories
        .iter()
        .filter(|(_, patterns)| patterns.iter().any(|p| text.contains(p)))
        .map(|(tag, _)| *tag)
        .collect::<Vec<_>>();
    let sha = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    eprintln!(
        "Native upgrade private diagnostic classification: {}",
        serde_json::json!({"stage":stage,"bytes":bytes.len(),"sha256":sha,"categories":tags,
            "known_no_matching_archive":text.contains("couldn't find a release to download"),
            "empty_release_selection":text.contains("no version to select"),
            "metadata_fetch_failed":text.contains("failed to fetch latest release information")
                || text.contains("couldn't fetch release information"),
            "metadata_decode_failed":text.contains("failed to decode latest release information"),
            "unexpected_eof":text.contains("eof"),
            "http_rate_limited":text.contains("429 too many requests"),
            "http_gateway_failure":text.contains("502 bad gateway")
                || text.contains("503 service unavailable") || text.contains("504 gateway timeout")
        })
    );
}

#[path = "common/test_scripts.rs"]
pub mod test_scripts;

#[path = "common/lifecycle.rs"]
pub mod lifecycle;
