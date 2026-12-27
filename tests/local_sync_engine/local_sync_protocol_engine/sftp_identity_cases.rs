//! Synthetic server-key observations in a fresh test subprocess, never host trust.
use super::{execute, options, storage_service, TestResult};
use std::{path::Path, process::Command, time::Duration};
use verysync_sidecar::{
    sync::CreateLocalSyncJob, sync::LocalSyncMode, sync::StorageProtocol, Error, ManagedInstance,
    TargetPath,
};

const WORKER: &str = "VERYSYNC_SYNTHETIC_SFTP_IDENTITY_WORKER";
const TEST: &str = "local_sync_protocol_engine::public_sftp_server_identity_reports_actual_wrong_and_matching_host_policies";
const RECEIPT: &str = "SFTP child receipt: ";

fn public_key(path: &Path) -> TestResult<String> {
    let python = crate::test_scripts::service_python("VERYSYNC_STORAGE_TEST_PYTHON")
        .ok_or("explicit private peer interpreter required")?;
    let output = Command::new(python)
        .args(["-c", "import paramiko,sys; k=paramiko.RSAKey.from_private_key_file(sys.argv[1]); print(k.get_name()+' '+k.get_base64())"])
        .arg(path)
        .output()?;
    if !output.status.success() || output.stdout.len() > 8192 {
        return Err("synthetic public-key extraction failed".into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn native_outcome<T>(result: &verysync_sidecar::Result<T>) -> TestResult<serde_json::Value> {
    let Err(mut error) = result.as_ref() else {
        return Ok(serde_json::json!({"accepted":true}));
    };
    while let Error::MutationOutcomeUnknown { source, .. } = error {
        error = source.as_ref();
    }
    let response = match error {
        Error::Api { response, .. }
        | Error::Http { response, .. }
        | Error::InvalidResponse {
            response: Some(response),
            ..
        } => response,
        _ => return Err("server-key observation did not receive an actual native response".into()),
    };
    // The private peer uses synthetic credentials. Retain the native response,
    // without interpreting an arbitrary HTTP refusal as verified SSH identity.
    Ok(
        serde_json::json!({"accepted":false,"status":response.status(),
        "native_body":String::from_utf8_lossy(response.body_bytes()),
        "verified_host_identity_claimed":false}),
    )
}

async fn worker(root: &Path) -> TestResult {
    let known = root.join("explicit-known-hosts");
    let data = super::isolated_case_child::read_private_handoff(root)?;
    if std::env::var_os("RCLONE_SFTP_KNOWN_HOSTS_FILE").as_deref() != Some(known.as_os_str()) {
        return Err("unexpected SFTP trust path".into());
    }
    match std::fs::symlink_metadata(&known) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
        Ok(_) => return Err("expected fresh trust file path".into()),
    }
    let field = |name: &str| data[name].as_str().ok_or("missing SFTP handoff field");
    let share = root.join("synthetic-share");
    super::private_fixture_directory::verify_private_directory(&share)?;
    let uri = field("uri")?;
    if !uri.starts_with("sftp://127.0.0.1:") {
        return Err("loopback SFTP endpoint required".into());
    }
    let target = crate::storage_service::remote_target(StorageProtocol::Sftp, uri)?
        .credentials(field("user")?, field("password")?)?;
    let endpoint = crate::storage_service::configured_target(
        target.endpoint(),
        serde_json::json!({"insecureTls":false}),
    )?;
    let wrong = field("wrong")?;
    let matching = field("matching")?;
    assert_ne!(wrong, matching);
    let records = {
        let mut records = Vec::new();
        let mut identities = Vec::new();
        for (kind, key, fill) in [("wrong", wrong, 0x35), ("matching", matching, 0xa1)] {
            let policy = format!("* {key}\n");
            std::fs::write(&known, &policy)?;
            let state = root.join(format!("state-{kind}"));
            let mut core = ManagedInstance::start(options(&state)?.management_request_timeout(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
            ))
            .await?;
            let identity = core.client().instance().device_id.clone();
            assert!(
                !identities.contains(&identity),
                "separate owned states reused an identity"
            );
            identities.push(identity.clone());
            let effect = async {
                // ManagedInstance creates this owned profile. Populate only its
                // disposable trust candidate before the first SFTP connection.
                let profile = state.join("profile").join(".ssh");
                std::fs::create_dir_all(&profile)?;
                std::fs::write(profile.join("known_hosts"), &policy)?;
                let probe = core
                    .client()
                    .local_sync()
                    .probe_storage_endpoint(&endpoint)
                    .await;
                let browse = core
                    .client()
                    .local_sync()
                    .browse_storage_endpoint(
                        &endpoint,
                        &verysync_sidecar::folders::FolderScope::Root,
                    )
                    .await;
                let probe_outcome = native_outcome(&probe)?;
                let browse_outcome = native_outcome(&browse)?;
                if kind == "matching" {
                    assert!(probe.is_ok(), "matching synthetic policy probe failed");
                    assert!(browse.is_ok(), "matching synthetic policy browse failed");
                }
                let mut copied = false;
                if browse.is_ok() {
                    let source = root.join(format!("source-{kind}"));
                    std::fs::create_dir(&source)?;
                    let name = format!("{kind} 中文 %.bin");
                    let payload = vec![fill; 128 * 1024 + 43];
                    std::fs::write(source.join(&name), &payload)?;
                    let job = core
                        .client()
                        .local_sync()
                        .create_job(
                            &CreateLocalSyncJob::new(
                                format!("synthetic {kind} host policy"),
                                verysync_sidecar::sync::StorageTarget::new(
                                    verysync_sidecar::sync::StorageBackend::Basic(
                                        TargetPath::local(
                                            verysync_sidecar::LocalAbsolutePath::parse(&source)
                                                .unwrap(),
                                        ),
                                    ),
                                    1,
                                    verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
                                )?,
                                endpoint.clone(),
                                LocalSyncMode::MirrorAToB {
                                    delete_extraneous: false,
                                },
                            )?
                            .ignore_permissions(true),
                        )
                        .await?;
                    execute(&core, &job.job_id).await?;
                    assert_eq!(std::fs::read(share.join(&name))?, payload);
                    assert_eq!(std::fs::read(source.join(&name))?, payload);
                    core.client().local_sync().delete_job(&job.job_id).await?;
                    assert_eq!(std::fs::read(share.join(&name))?, payload);
                    copied = true;
                }
                assert_eq!(
                    std::fs::read(share.join("sentinel.bin"))?,
                    b"retained destination-only bytes"
                );
                assert_eq!(std::fs::read(&known)?, policy.as_bytes());
                assert_eq!(
                    std::fs::read(profile.join("known_hosts"))?,
                    policy.as_bytes()
                );
                assert_eq!(core.client().system_status().await?.device_id, identity);
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(serde_json::json!({
                    "policy":kind,"probe":probe_outcome,"browse":browse_outcome,
                    "actual_copy_and_all_bytes":copied,"unregister_preserves_files":copied,
                    "target_only_sentinel_retained":true,"identity_retained":true,
                    "both_owned_trust_candidates_unchanged":true,
                    "verified_server_identity_claimed":false
                }))
            }
            .await;
            let exit = core
                .shutdown(verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
                ))
                .await
                .and_then(crate::lifecycle::confirmed_exit)?;
            assert_eq!(exit.code, Some(0));
            assert!(!exit.forced && exit.tree_stopped && exit.state_released);
            let mut record = effect?;
            record["normal_tree_and_state_exit"] = true.into();
            records.push(record);
        }
        assert_eq!(identities.len(), 2);
        std::fs::remove_file(&known)?;
        records
    };
    println!(
        "{RECEIPT}{}",
        serde_json::json!({"records":records,
        "only_fresh_test_subprocess_environment":true,"two_fresh_owned_generations":true,
        "two_distinct_native_device_identities":true,
        "distinct_synthetic_keys":true,"insecure_tls_false":true,"system_trust_unchanged":true,
        "explicit_trust_file_removed":!known.try_exists()?,
        "verified_server_identity_claimed":false})
    );
    Ok(())
}

fn with_cleanup<T>(result: TestResult<T>, cleanup: TestResult, action: &str) -> TestResult<T> {
    match (result, cleanup) {
        (result, Ok(())) => result,
        (Ok(_), Err(error)) => Err(format!("{action} failed: {error}").into()),
        (Err(primary), Err(error)) => Err(format!("{primary}; {action} failed: {error}").into()),
    }
}

fn run_worker(root: &Path, peer: &storage_service::Service) -> TestResult<serde_json::Value> {
    std::fs::write(
        peer.share.join("sentinel.bin"),
        b"retained destination-only bytes",
    )?;
    let wrong = public_key(&root.join("synthetic-client-key.pem"))?;
    let matching = public_key(&root.join("synthetic-host-key.pem"))?;
    super::isolated_case_child::handoff(
        root,
        &serde_json::json!({
            "uri":peer.endpoint.endpoint().uri(),"user":peer.endpoint.endpoint().extra()["user"],
            "password":peer.endpoint.endpoint().extra()["password"],"wrong":wrong,"matching":matching
        }),
    )?;
    let receipt = super::isolated_case_child::exact(
        TEST,
        WORKER,
        root,
        &[(
            "RCLONE_SFTP_KNOWN_HOSTS_FILE",
            &root.join("explicit-known-hosts"),
        )],
        RECEIPT,
    )?;
    if receipt["records"].as_array().map(Vec::len) != Some(2)
        || receipt["explicit_trust_file_removed"] != true
        || root.join("explicit-known-hosts").try_exists()?
    {
        return Err("invalid SFTP worker receipt".into());
    }
    Ok(receipt)
}

pub async fn run() -> TestResult {
    if let Some(root) = std::env::var_os(WORKER) {
        return worker(Path::new(&root)).await;
    }
    let owned = tempfile::Builder::new().prefix("vs-sftp-host-").tempdir()?;
    let root = owned.path();
    super::private_fixture_directory::protect_directory(root)?;
    let result = (|| {
        let mut peer =
            storage_service::Service::start(StorageProtocol::Sftp, root, Duration::ZERO)?;
        let receipt = run_worker(root, &peer);
        with_cleanup(receipt, peer.stop(), "SFTP peer stop")
    })();
    let root = owned.keep();
    let removed = super::private_fixture_directory::remove_owned_private_directory(
        &root,
        &std::env::temp_dir(),
        "vs-sftp-host-",
    );
    let mut receipt = with_cleanup(result, removed, "SFTP root removal")?;
    receipt["peer_stopped"] = true.into();
    println!("public SFTP server identity boundary evidence: {receipt}");
    Ok(())
}
