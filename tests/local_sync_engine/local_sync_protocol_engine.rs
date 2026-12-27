//! Actual native protocol traffic and data effects, with synthetic owned peers.
use crate::managed_fixture;

#[path = "local_sync_protocol_engine/sftp_identity_cases.rs"]
mod sftp_identity_cases;
use crate::storage_diagnostic;
use crate::storage_service;

use managed_fixture::{options, TestResult};
use std::time::Duration;
use verysync_sidecar::{
    sync::CreateLocalSyncJob, sync::LocalSyncJobId, sync::LocalSyncMode, sync::LocalSyncRun,
    sync::StorageEndpoint, sync::StorageProtocol, ManagedInstance, TargetPath,
};

#[tokio::test]
async fn public_sftp_server_identity_reports_actual_wrong_and_matching_host_policies() -> TestResult
{
    sftp_identity_cases::run().await
}

async fn execute(core: &ManagedInstance, id: &LocalSyncJobId) -> TestResult<LocalSyncRun> {
    let operation = core.client().local_sync().start_preview(id).await?;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let status = core.client().local_sync().status(id).await?;
            assert_eq!(status.operation_id.as_ref(), Some(&operation.id));
            assert!(status.last_error.as_deref().unwrap_or_default().is_empty());
            if status.state == "idle" {
                break Ok::<(), Box<dyn std::error::Error + Send + Sync>>(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    let preview = core.client().local_sync().preview(id).await?;
    assert_eq!(preview.operation_id, operation.id);
    assert!(preview.count > 0);
    let receipt = core
        .client()
        .local_sync()
        .run_preview(
            id,
            &preview.id,
            &verysync_sidecar::sync::LocalSyncSelection::all(),
        )
        .await?;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let run = core.client().local_sync().run(id).await?;
            assert_eq!(run.id, receipt.id);
            if !run.finished.starts_with("0001-") {
                assert_eq!(run.summary.failed, 0);
                return Ok(run);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?
}
async fn protocol_effects(protocol: StorageProtocol) -> TestResult {
    let root = tempfile::Builder::new().prefix("vsp-").tempdir()?.keep();
    let source = root.join("source");
    std::fs::create_dir_all(source.join("nested"))?;
    let payload = b"actual VerySync native protocol payload";
    std::fs::write(source.join("nested").join("payload 中文 %.txt"), payload)?;
    let mut server = storage_service::Service::start(protocol, &root, Duration::ZERO)?;
    std::fs::write(
        server.share.join("sentinel.bin"),
        b"protocol destination-only sentinel",
    )?;
    // rclone v1.69.3 SFTP getSftpConnection retries authentication failures
    // through its native pacer. Explicitly budget this observed native work;
    // the library's ten-second default remains unchanged. A deadline error
    // must never be reported as a completed authentication refusal.
    let request_seconds = if protocol == StorageProtocol::Sftp {
        30
    } else {
        10
    };
    let settings = options(&root.join("core"))?.management_request_timeout(
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(request_seconds)).unwrap(),
    );
    let mut core = ManagedInstance::start(settings).await?;
    let identity = core.client().instance().device_id.clone();
    let authentication_started = std::time::Instant::now();
    let bad = core
        .client()
        .local_sync()
        .probe_storage_endpoint(&server.bad_endpoint)
        .await;
    let error = bad.expect_err("native core accepted incorrect remote credentials");
    let cause = match &error {
        verysync_sidecar::Error::MutationOutcomeUnknown { source, .. } => source.as_ref(),
        other => other,
    };
    assert!(
        matches!(
            cause,
            verysync_sidecar::Error::Api { .. }
                | verysync_sidecar::Error::Http { .. }
                | verysync_sidecar::Error::AccessDenied { .. }
        ),
        "incorrect credentials did not produce an actual native rejection: {cause:?}"
    );
    let authentication_refusal_elapsed_ms = authentication_started.elapsed().as_millis();
    let probe = core
        .client()
        .local_sync()
        .probe_storage_endpoint(&server.endpoint)
        .await?;
    assert!(!probe.time_precision.is_empty());
    core.client()
        .local_sync()
        .create_storage_directory(
            &server.endpoint,
            &verysync_sidecar::folders::FolderScope::Root,
            &verysync_sidecar::files::PathSegment::parse("created \u{4e2d}\u{6587} %")?,
        )
        .await?;
    assert!(server.share.join("created 中文 %").is_dir());
    let listed = core
        .client()
        .local_sync()
        .browse_storage_endpoint(
            &server.endpoint,
            &verysync_sidecar::folders::FolderScope::Root,
        )
        .await?;
    assert!(listed
        .entries
        .iter()
        .any(|e| e.path == "created 中文 %" && e.directory));
    let local = verysync_sidecar::sync::StorageTarget::new(
        verysync_sidecar::sync::StorageBackend::Basic(TargetPath::local(
            verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap(),
        )),
        1,
        verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
    )?;
    let options = CreateLocalSyncJob::new(
        "Explicit synthetic protocol job",
        local,
        server.endpoint.clone(),
        LocalSyncMode::MirrorAToB {
            delete_extraneous: false,
        },
    )?
    .ignore_permissions(true);
    let job = core.client().local_sync().create_job(&options).await?;
    let completed = match execute(&core, &job.job_id).await {
        Ok(run) => run,
        Err(error) => {
            if let Some(native) = error.downcast_ref::<verysync_sidecar::Error>() {
                storage_diagnostic::native_rejection(native, server.endpoint.endpoint(), &root);
            }
            return Err(error);
        }
    };
    assert_eq!(
        std::fs::read(server.share.join("nested").join("payload 中文 %.txt"))?,
        payload
    );
    assert_eq!(
        std::fs::read(source.join("nested").join("payload 中文 %.txt"))?,
        payload
    );
    assert_eq!(
        std::fs::read(server.share.join("sentinel.bin"))?,
        b"protocol destination-only sentinel"
    );
    let results = core
        .client()
        .local_sync()
        .run_results(
            &job.job_id,
            &completed.id,
            verysync_sidecar::sync::OffsetPage::new(0, verysync_sidecar::PageSize::new(100)?)?,
        )
        .await?;
    assert!(results
        .iter()
        .any(|r| r.path == "nested/payload 中文 %.txt" && r.bytes == Some(payload.len() as u64)));
    core.client().local_sync().delete_job(&job.job_id).await?;
    assert_eq!(
        std::fs::read(server.share.join("nested").join("payload 中文 %.txt"))?,
        payload
    );
    assert_eq!(core.client().system_status().await?.device_id, identity);
    let core_arch = core.client().instance().version.arch.clone();
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    server.stop()?;
    println!(
        "public storage protocol evidence: {}",
        serde_json::json!({
        "protocol":format!("{protocol:?}"),"explicit_management_request_seconds":request_seconds,"authentication_refusal_elapsed_ms":authentication_refusal_elapsed_ms,"native_rust_test_arch":std::env::consts::ARCH,
        "native_core_reported_arch":core_arch,"protocol_peer_python_platform":server.python_platform,
        "actual_incorrect_credentials_refused":true,"actual_native_probe":true,
        "actual_protocol_directory_creation_and_listing":true,"actual_exact_preview_operation":true,
        "actual_explicit_native_protocol_run":true,"actual_payload_and_source_bytes":true,
        "actual_destination_only_sentinel_preserved":true,"actual_result_payload_byte_count":true,
        "actual_registration_removal_preserves_data":true,"actual_same_identity":true,
        "actual_normal_core_tree_exit":true,"actual_exact_protocol_peer_stopped":true})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}
#[tokio::test]
async fn public_ftp_uses_the_native_core_for_actual_authenticated_data_effects() -> TestResult {
    protocol_effects(StorageProtocol::Ftp).await
}
#[tokio::test]
async fn public_sftp_uses_the_native_core_for_actual_authenticated_data_effects() -> TestResult {
    protocol_effects(StorageProtocol::Sftp).await
}
#[tokio::test]
async fn public_webdav_uses_the_native_core_for_actual_authenticated_data_effects() -> TestResult {
    protocol_effects(StorageProtocol::WebDav).await
}
#[tokio::test]
async fn public_smb_uses_the_native_core_for_actual_authenticated_data_effects() -> TestResult {
    protocol_effects(StorageProtocol::Smb).await
}

#[tokio::test]
async fn public_ftp_anonymous_authentication_has_actual_refusal_and_data_effects() -> TestResult {
    use verysync_sidecar::Error;
    let root = tempfile::Builder::new()
        .prefix("vs-ftp-anonymous-")
        .tempdir()?
        .keep();
    let source = root.join("source");
    std::fs::create_dir(&source)?;
    let payload = vec![0x5d; 131072];
    std::fs::write(source.join("anonymous %.bin"), &payload)?;
    let mut peer = storage_service::Service::start_anonymous_ftp(&root)?;
    std::fs::write(peer.share.join("sentinel.bin"), b"anonymous target-only")?;
    let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let denied = core
        .client()
        .local_sync()
        .browse_storage_endpoint(
            &peer.bad_endpoint,
            &verysync_sidecar::folders::FolderScope::Root,
        )
        .await
        .expect_err("anonymous-only peer must refuse an ordinary named user");
    let cause = match &denied {
        Error::MutationOutcomeUnknown { source, .. } => source.as_ref(),
        other => other,
    };
    assert!(
        matches!(
            cause,
            Error::Api { .. } | Error::Http { .. } | Error::AccessDenied { .. }
        ),
        "actual native authentication refusal, not a timeout, required"
    );
    core.client()
        .local_sync()
        .probe_storage_endpoint(&peer.endpoint)
        .await?;
    let listing = core
        .client()
        .local_sync()
        .browse_storage_endpoint(
            &peer.endpoint,
            &verysync_sidecar::folders::FolderScope::Root,
        )
        .await?;
    assert!(listing.entries.iter().any(|x| x.path == "sentinel.bin"));
    let job = core
        .client()
        .local_sync()
        .create_job(
            &CreateLocalSyncJob::new(
                "explicit anonymous FTP",
                verysync_sidecar::sync::StorageTarget::new(
                    verysync_sidecar::sync::StorageBackend::Basic(TargetPath::local(
                        verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap(),
                    )),
                    1,
                    verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
                )?,
                peer.endpoint.clone(),
                LocalSyncMode::MirrorAToB {
                    delete_extraneous: false,
                },
            )?
            .ignore_permissions(true),
        )
        .await?;
    let first = execute(&core, &job.job_id).await?;
    assert_eq!(first.summary.failed, 0);
    assert_eq!(std::fs::read(peer.share.join("anonymous %.bin"))?, payload);
    crate::lifecycle::restart(&mut core).await?;
    let retained = core.client().local_sync().job(&job.job_id).await?;
    assert_eq!(retained.side_b.extra()["user"], "anonymous");
    let next = vec![0x36; 65536];
    std::fs::write(source.join("after-restart.bin"), &next)?;
    let second = execute(&core, &job.job_id).await?;
    assert_ne!(first.id, second.id);
    assert_eq!(second.summary.failed, 0);
    for path in [&source, &peer.share] {
        assert_eq!(std::fs::read(path.join("anonymous %.bin"))?, payload);
        assert_eq!(std::fs::read(path.join("after-restart.bin"))?, next);
    }
    assert_eq!(
        std::fs::read(peer.share.join("sentinel.bin"))?,
        b"anonymous target-only"
    );
    core.client().local_sync().delete_job(&job.job_id).await?;
    assert_eq!(std::fs::read(peer.share.join("after-restart.bin"))?, next);
    assert_eq!(core.client().system_status().await?.device_id, identity);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    peer.stop()?;
    let observations = std::fs::read_to_string(&peer.observation_log)?
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .collect::<Vec<_>>();
    assert!(
        observations
            .iter()
            .any(|v| v["owned_ftp_event"] == "anonymous_authentication"
                && v["anonymous_user"] == true)
    );
    std::fs::remove_dir_all(&root)?;
    assert!(!root.exists());
    println!(
        "public anonymous FTP authentication evidence: {}",
        serde_json::json!({
        "actual_named_user_refused":true,"actual_anonymous_peer_identity_observed":true,
        "actual_probe_and_browse":true,"actual_two_explicit_previews_and_runs":true,
        "actual_exact_source_and_destination_bytes":true,"actual_same_identity_restart_and_credentials":true,
        "actual_sentinel_and_removal_retention":true,"actual_normal_tree_state_and_peer_cleanup":true,
        "ftp_tls_or_server_identity_claimed":false})
    );
    Ok(())
}

#[tokio::test]
async fn public_https_webdav_rejects_untrusted_certificate_and_requires_explicit_bypass_for_data(
) -> TestResult {
    use sha2::{Digest, Sha256};
    use verysync_sidecar::Error;
    let root = tempfile::Builder::new()
        .prefix("vs-dav-tls-")
        .tempdir()?
        .keep();
    let source = root.join("source");
    std::fs::create_dir(&source)?;
    let payload = vec![0x7b; 262144];
    std::fs::write(source.join("tls-payload.bin"), &payload)?;
    let mut peer = storage_service::Service::start_https(&root)?;
    std::fs::write(peer.share.join("sentinel.bin"), b"TLS target-only")?;
    let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let checked = storage_service::configured_target(
        peer.endpoint.endpoint(),
        serde_json::json!({"insecureTls":false}),
    )?;
    let refused = core
        .client()
        .local_sync()
        .probe_storage_endpoint(&checked)
        .await
        .unwrap_err();
    let Error::MutationOutcomeUnknown {
        source: refusal, ..
    } = refused
    else {
        return Err("expected a completed native TLS refusal, not a management timeout".into());
    };
    let response = match refusal.as_ref() {
        Error::Api { response, .. } | Error::Http { response, .. } => response,
        error => return Err(format!("expected native TLS response, observed {error:?}").into()),
    };
    let text = String::from_utf8_lossy(response.body_bytes()).to_ascii_lowercase();
    assert!(
        text.contains("certificate")
            && (text.contains("unknown authority") || text.contains("untrusted"))
    );
    assert!(!peer.share.join("tls-payload.bin").exists());
    let permitted = storage_service::configured_target(
        checked.endpoint(),
        serde_json::json!({"insecureTls":true}),
    )?;
    core.client()
        .local_sync()
        .probe_storage_endpoint(&permitted)
        .await?;
    let credentials_error = core
        .client()
        .local_sync()
        .probe_storage_endpoint(&storage_service::configured_target(
            peer.bad_endpoint.endpoint(),
            serde_json::json!({"insecureTls":true}),
        )?)
        .await
        .expect_err("TLS bypass must not bypass authentication");
    let credentials_cause = match &credentials_error {
        Error::MutationOutcomeUnknown { source, .. } => source.as_ref(),
        error => error,
    };
    assert!(
        matches!(
            credentials_cause,
            Error::Api { .. } | Error::Http { .. } | Error::AccessDenied { .. }
        ),
        "expected a completed authentication refusal, observed {credentials_cause:?}"
    );
    let job = core
        .client()
        .local_sync()
        .create_job(
            &CreateLocalSyncJob::new(
                "explicit synthetic TLS",
                verysync_sidecar::sync::StorageTarget::new(
                    verysync_sidecar::sync::StorageBackend::Basic(TargetPath::local(
                        verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap(),
                    )),
                    1,
                    verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
                )?,
                permitted,
                LocalSyncMode::MirrorAToB {
                    delete_extraneous: false,
                },
            )?
            .ignore_permissions(true),
        )
        .await?;
    let run = execute(&core, &job.job_id).await?;
    assert_eq!(run.summary.failed, 0);
    assert_eq!(std::fs::read(peer.share.join("tls-payload.bin"))?, payload);
    assert_eq!(std::fs::read(source.join("tls-payload.bin"))?, payload);
    assert_eq!(
        std::fs::read(peer.share.join("sentinel.bin"))?,
        b"TLS target-only"
    );
    core.client().local_sync().delete_job(&job.job_id).await?;
    assert_eq!(std::fs::read(peer.share.join("tls-payload.bin"))?, payload);
    assert_eq!(core.client().system_status().await?.device_id, identity);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    peer.stop()?;
    println!(
        "public HTTPS storage boundary evidence: {}",
        serde_json::json!({"actual_private_tls_listener":true,"actual_unknown_certificate_refused":true,"actual_no_copy_before_explicit_choice":true,"actual_explicit_insecure_probe_succeeds":true,"actual_wrong_credentials_still_refused":true,"actual_exact_native_preview_and_run":true,"actual_all_source_and_target_payload_bytes":true,"actual_target_only_sentinel_retained":true,"actual_registration_removal_keeps_data":true,"actual_same_identity_and_normal_owned_exit":true,"certificate_pem_sha256":format!("{:x}",Sha256::digest(std::fs::read(root.join("private-tls").join("synthetic-webdav-cert.pem"))?)),"trusted_identity_positive_claimed":false,"system_trust_modified":false})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn public_smb_domain_ntlm_and_guest_selection_have_actual_peer_and_data_effects() -> TestResult
{
    use verysync_sidecar::Error;
    for mode in ["domain", "guest"] {
        let root = tempfile::Builder::new()
            .prefix("vs-smb-auth-")
            .tempdir()?
            .keep();
        let source = root.join("source");
        std::fs::create_dir(&source)?;
        let payload = b"actual SMB selected authentication payload";
        std::fs::write(source.join("auth.bin"), payload)?;
        let mut peer = storage_service::Service::start_smb_auth(&root, mode)?;
        std::fs::write(
            peer.share.join("sentinel.bin"),
            b"authentication target-only",
        )?;
        let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
        let identity = core.client().instance().device_id.clone();
        let bad = if mode == "domain" {
            storage_service::configured_target(
                peer.endpoint.endpoint(),
                serde_json::json!({"domain":"WRONG-SYNTHETIC"}),
            )?
        } else {
            storage_service::configured_target(
                peer.bad_endpoint.endpoint(),
                serde_json::json!({"guest":false}),
            )?
        };
        let refusal = core
            .client()
            .local_sync()
            .probe_storage_endpoint(&bad)
            .await
            .expect_err("private SMB authentication policy was ignored");
        let cause = match &refusal {
            Error::MutationOutcomeUnknown { source, .. } => source.as_ref(),
            error => error,
        };
        assert!(
            matches!(
                cause,
                Error::Api { .. } | Error::Http { .. } | Error::AccessDenied { .. }
            ),
            "expected native refusal rather than timeout: {cause:?}"
        );
        if mode == "domain" {
            let wrong_password = storage_service::configured_target(
                peer.bad_endpoint.endpoint(),
                serde_json::json!({"domain":"VS-SYNTHETIC"}),
            )?;
            let error = core
                .client()
                .local_sync()
                .probe_storage_endpoint(&wrong_password)
                .await
                .expect_err("domain selection must not replace password verification");
            let cause = match &error {
                Error::MutationOutcomeUnknown { source, .. } => source.as_ref(),
                error => error,
            };
            assert!(matches!(
                cause,
                Error::Api { .. } | Error::Http { .. } | Error::AccessDenied { .. }
            ));
        }
        core.client()
            .local_sync()
            .probe_storage_endpoint(&peer.endpoint)
            .await?;
        let job = core
            .client()
            .local_sync()
            .create_job(
                &CreateLocalSyncJob::new(
                    "explicit SMB authentication",
                    verysync_sidecar::sync::StorageTarget::new(
                        verysync_sidecar::sync::StorageBackend::Basic(TargetPath::local(
                            verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap(),
                        )),
                        1,
                        verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
                    )?,
                    peer.endpoint.clone(),
                    LocalSyncMode::MirrorAToB {
                        delete_extraneous: false,
                    },
                )?
                .ignore_permissions(true),
            )
            .await?;
        execute(&core, &job.job_id).await?;
        assert_eq!(std::fs::read(peer.share.join("auth.bin"))?, payload);
        assert_eq!(std::fs::read(source.join("auth.bin"))?, payload);
        assert_eq!(
            std::fs::read(peer.share.join("sentinel.bin"))?,
            b"authentication target-only"
        );
        assert_eq!(core.client().system_status().await?.device_id, identity);
        let exit = crate::lifecycle::shutdown(&mut core).await?;
        assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
        peer.stop()?;
        let records = std::fs::read_to_string(root.join("smb-auth-observations.jsonl"))?
            .lines()
            .map(serde_json::from_str::<serde_json::Value>)
            .collect::<Result<Vec<_>, _>>()?;
        assert!(records
            .iter()
            .any(|r| r["policy_matched"] == false && r["status"] == 0xC000006Du64));
        assert!(records
            .iter()
            .any(|r| r["policy_matched"] == true && r["status"] == 0));
        if mode == "domain" {
            assert!(records
                .iter()
                .any(|r| r["policy_matched"] == true && r["status"] == 0xC000006Du64));
            assert!(records
                .iter()
                .any(|r| r["status"] == 0 && r["user_present"] == true && r["session_flags"] == 0));
        } else {
            assert!(records.iter().any(|r| r["status"] == 0
                && r["user_present"] == false
                && r["session_flags"] == 1));
        }
        println!(
            "public SMB authentication boundary evidence: {}",
            serde_json::json!({"mode":mode,"actual_wrong_policy_refused":true,"actual_native_authentication_fields_observed":true,"actual_native_probe_and_explicit_copy":true,"actual_source_and_target_payload_bytes":true,"actual_target_only_sentinel_retained":true,"actual_same_identity_and_normal_owned_exit":true,"peer_observations":records,"active_directory_or_kerberos_claimed":false})
        );
        std::fs::remove_dir_all(root)?;
    }
    Ok(())
}

#[tokio::test]
async fn public_sftp_inline_key_copies_real_bytes_and_preserves_native_probe_boundary() -> TestResult
{
    use verysync_sidecar::Error;
    let root = tempfile::Builder::new()
        .prefix("vs-sftp-inline-")
        .tempdir()?
        .keep();
    let source = root.join("source");
    std::fs::create_dir(&source)?;
    let bytes = b"actual inline SFTP key authenticated payload";
    std::fs::write(source.join("key-auth.bin"), bytes)?;
    let mut peer = storage_service::Service::start(StorageProtocol::Sftp, &root, Duration::ZERO)?;
    std::fs::write(
        peer.share.join("sentinel.bin"),
        b"retained destination bytes",
    )?;
    let user = peer.endpoint.endpoint().extra()["user"]
        .as_str()
        .ok_or("synthetic user absent")?;
    let key_target = |name: &str| -> TestResult<verysync_sidecar::sync::StorageTarget> {
        use verysync_sidecar::sync::{
            NativeTimeoutOverride, SftpPrivateKey, StorageBackend, StorageRemoteUri, StorageTarget,
        };
        Ok(StorageTarget::new(
            StorageBackend::Sftp {
                uri: StorageRemoteUri::parse(
                    StorageProtocol::Sftp,
                    peer.endpoint.endpoint().uri(),
                )?,
                key: Some(SftpPrivateKey::InlinePem(std::fs::read_to_string(
                    root.join(name),
                )?)),
                channels: None,
                compression: None,
                insecure_tls: Some(true),
            },
            1,
            NativeTimeoutOverride::Seconds(std::num::NonZeroU16::new(6).unwrap()),
        )?
        .credentials(user, "")?)
    };
    let good = key_target("synthetic-client-key.pem")?;
    let wrong = key_target("synthetic-host-key.pem")?;
    let mut core = ManagedInstance::start(options(&root.join("core"))?.management_request_timeout(
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
    ))
    .await?;
    let identity = core.client().instance().device_id.clone();
    let started = std::time::Instant::now();
    let bad = core
        .client()
        .local_sync()
        .browse_storage_endpoint(&wrong, &verysync_sidecar::folders::FolderScope::Root)
        .await
        .unwrap_err();
    assert!(
        matches!(
            bad,
            Error::Api { .. } | Error::Http { .. } | Error::AccessDenied { .. }
        ),
        "wrong private key must be an actual native rejection"
    );
    let wrong_key_refusal_ms = started.elapsed().as_millis();
    let probe = core
        .client()
        .local_sync()
        .probe_storage_endpoint(&good)
        .await
        .unwrap_err();
    let Error::MutationOutcomeUnknown { source: cause, .. } = probe else {
        return Err("expected native probe outcome boundary".into());
    };
    let response = match *cause {
        Error::Api { response, .. } | Error::Http { response, .. } => response,
        _ => return Err("expected actual native probe error, not request timeout".into()),
    };
    let native: serde_json::Value = serde_json::from_slice(response.body_bytes())?;
    assert_eq!(response.status(), 500);
    assert!(native["error"]
        .as_str()
        .is_some_and(|s| s.contains("no key found")));
    let listing = core
        .client()
        .local_sync()
        .browse_storage_endpoint(&good, &verysync_sidecar::folders::FolderScope::Root)
        .await?;
    assert!(listing
        .entries
        .iter()
        .any(|entry| entry.path == "sentinel.bin"));
    let job = core
        .client()
        .local_sync()
        .create_job(
            &CreateLocalSyncJob::new(
                "explicit inline key",
                verysync_sidecar::sync::StorageTarget::new(
                    verysync_sidecar::sync::StorageBackend::Basic(TargetPath::local(
                        verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap(),
                    )),
                    1,
                    verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
                )?,
                good,
                LocalSyncMode::MirrorAToB {
                    delete_extraneous: false,
                },
            )?
            .ignore_permissions(true),
        )
        .await?;
    let run = execute(&core, &job.job_id).await?;
    assert_eq!(run.summary.failed, 0);
    assert_eq!(std::fs::read(peer.share.join("key-auth.bin"))?, bytes);
    assert_eq!(std::fs::read(source.join("key-auth.bin"))?, bytes);
    assert_eq!(
        std::fs::read(peer.share.join("sentinel.bin"))?,
        b"retained destination bytes"
    );
    core.client().local_sync().delete_job(&job.job_id).await?;
    assert_eq!(std::fs::read(peer.share.join("key-auth.bin"))?, bytes);
    assert_eq!(core.client().system_status().await?.device_id, identity);
    let exit = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert_eq!(exit.code, Some(0));
    assert!(!exit.forced && exit.tree_stopped && exit.state_released);
    peer.stop()?;
    println!("native inline SFTP key wrong_key_actual_rejection_ms={wrong_key_refusal_ms} no_password_fallback=true key_authenticated_browse=true exact_preview_run=true all_file_bytes=true registration_removal_keeps_files=true identity_retained=true native_probe500_key_parser_boundary=true verified_host_identity_not_claimed=true normal_tree_exit=true");
    std::fs::remove_dir_all(root)?;
    Ok(())
}

use crate::isolated_case_child;
use storage_service::private_fixture_directory;

#[tokio::test]
async fn private_ca_https_webdav_trusted_chain_hostname_credentials_and_data_are_verified(
) -> TestResult {
    use std::path::PathBuf;
    const TEST: &str =
        "local_sync_protocol_engine::private_ca_https_webdav_trusted_chain_hostname_credentials_and_data_are_verified";
    const MARKER: &str = "VERYSYNC_DAV_WORKER";
    const PREFIX: &str = "WebDAV child receipt: ";
    let payload = vec![0x6d; 262144];
    let Some(worker) = std::env::var_os(MARKER) else {
        let owned = tempfile::Builder::new().prefix("vs-dav-ca-").tempdir()?;
        let root = owned.path().to_path_buf();
        private_fixture_directory::protect_directory(&root)?;
        let source = root.join("source");
        std::fs::create_dir(&source)?;
        std::fs::write(source.join("trusted TLS %.bin"), &payload)?;
        let mut peer = storage_service::Service::start_private_ca_https(&root)?;
        std::fs::write(peer.share.join("sentinel.bin"), b"trusted TLS target-only")?;
        let uri = peer.endpoint.endpoint().uri();
        isolated_case_child::handoff(
            &root,
            &serde_json::json!({
            "uri":uri,"wrong":uri.replacen("localhost","127.0.0.1",1),
            "user":peer.endpoint.endpoint().extra()["user"],"password":peer.endpoint.endpoint().extra()["password"],
            "bad":peer.bad_endpoint.endpoint().extra()["password"],"share":peer.share,"source":source,
            "ca":peer.ca_sha256,"leaf":peer.leaf_sha256}),
        )?;
        let result = isolated_case_child::exact(
            TEST,
            MARKER,
            &root,
            &[(
                "RCLONE_CA_CERT",
                peer.ca_cert.as_deref().ok_or("missing CA")?,
            )],
            PREFIX,
        );
        peer.stop()?;
        let receipt = result?;
        if receipt
            != serde_json::json!({"verified":true,"ca":peer.ca_sha256,"leaf":peer.leaf_sha256})
        {
            return Err("invalid DAV receipt".into());
        }
        owned.close()?;
        assert!(!root.try_exists()?);
        println!(
            "private HTTPS WebDAV evidence: {}",
            serde_json::json!({
            "trust_mechanism":"rclone_ca_cert_env","system_trust_mutations":0,
            "actual_strict_chain_and_hostname_success":true,"actual_wrong_hostname_refused":true,
            "actual_wrong_credentials_refused":true,"actual_owned_peer_and_private_files_removed":true,
            "actual_no_transfer_before_explicit_run":true,"actual_exact_payloads_before_and_after_restart":true,
            "actual_strict_policy_persisted":true,"actual_normal_tree_and_state_release":true,
            "ca_sha256":peer.ca_sha256,"leaf_sha256":peer.leaf_sha256})
        );
        return Ok(());
    };
    dav_child(PathBuf::from(worker), payload, PREFIX).await
}
async fn dav_child(root: std::path::PathBuf, payload: Vec<u8>, prefix: &str) -> TestResult {
    use std::path::PathBuf;
    use verysync_sidecar::Error;
    let data = isolated_case_child::read_handoff(
        &root,
        "RCLONE_CA_CERT",
        &root.join("private-tls/private-ca.pem").canonicalize()?,
    )?;
    let field = |key: &str| data[key].as_str().ok_or("missing DAV handoff field");
    let source = root.join("source");
    let share = root.join("synthetic-share");
    assert_eq!(PathBuf::from(field("source")?), source);
    assert_eq!(PathBuf::from(field("share")?), share);
    let endpoint =
        |uri: &str, password: &str| -> TestResult<verysync_sidecar::sync::StorageTarget> {
            let target = storage_service::remote_target(StorageProtocol::WebDav, field(uri)?)?
                .credentials(field("user")?, field(password)?)?;
            storage_service::configured_target(
                target.endpoint(),
                serde_json::json!({"insecureTls":false}),
            )
        };
    let checked = endpoint("uri", "password")?;
    assert!(checked.endpoint().uri().starts_with("https://localhost:"));
    let wrong_host = endpoint("wrong", "password")?;
    let bad = endpoint("uri", "bad")?;
    let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let identity = core.client().instance().device_id.clone();
    core.client()
        .local_sync()
        .probe_storage_endpoint(&checked)
        .await?;
    let refused = core
        .client()
        .local_sync()
        .probe_storage_endpoint(&wrong_host)
        .await
        .expect_err("trusted chain must not bypass hostname validation");
    let cause = match &refused {
        Error::MutationOutcomeUnknown { source, .. } => source.as_ref(),
        error => error,
    };
    let response = match cause {
        Error::Api { response, .. } | Error::Http { response, .. } => response,
        error => {
            return Err(
                format!("expected completed native hostname refusal, observed {error:?}").into(),
            )
        }
    };
    let text = String::from_utf8_lossy(response.body_bytes()).to_ascii_lowercase();
    assert!(
        text.contains("certificate")
            && (text.contains("127.0.0.1") || text.contains("ip san") || text.contains("hostname"))
    );
    let denied = core
        .client()
        .local_sync()
        .probe_storage_endpoint(&bad)
        .await
        .expect_err("strict TLS must retain credential validation");
    let denied = match &denied {
        Error::MutationOutcomeUnknown { source, .. } => source.as_ref(),
        error => error,
    };
    assert!(
        matches!(
            denied,
            Error::Api { .. } | Error::Http { .. } | Error::AccessDenied { .. }
        ),
        "actual credential refusal required, observed {denied:?}"
    );
    assert!(!share.join("trusted TLS %.bin").exists());
    let job = core
        .client()
        .local_sync()
        .create_job(
            &CreateLocalSyncJob::new(
                "strict trusted HTTPS",
                verysync_sidecar::sync::StorageTarget::new(
                    verysync_sidecar::sync::StorageBackend::Basic(TargetPath::local(
                        verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap(),
                    )),
                    1,
                    verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
                )?,
                checked,
                LocalSyncMode::MirrorAToB {
                    delete_extraneous: false,
                },
            )?
            .ignore_permissions(true),
        )
        .await?;
    assert_disabled_insecure_tls_readback(&job.side_b);
    let first = execute(&core, &job.job_id).await?;
    assert_eq!(first.summary.failed, 0);
    assert_eq!(std::fs::read(share.join("trusted TLS %.bin"))?, payload);
    crate::lifecycle::restart(&mut core).await?;
    let retained = core.client().local_sync().job(&job.job_id).await?;
    assert_disabled_insecure_tls_readback(&retained.side_b);
    core.client()
        .local_sync()
        .probe_storage_endpoint(&verysync_sidecar::sync::StorageTarget::from_snapshot(
            &retained.side_b,
            verysync_sidecar::PathStyle::Unix,
        )?)
        .await?;
    let next_payload = vec![0x93; 131072];
    std::fs::write(source.join("after-restart.bin"), &next_payload)?;
    let next = execute(&core, &job.job_id).await?;
    assert_ne!(first.id, next.id);
    assert_eq!(next.summary.failed, 0);
    for path in [&source, &share] {
        assert_eq!(std::fs::read(path.join("trusted TLS %.bin"))?, payload);
        assert_eq!(std::fs::read(path.join("after-restart.bin"))?, next_payload);
    }
    assert_eq!(
        std::fs::read(share.join("sentinel.bin"))?,
        b"trusted TLS target-only"
    );
    core.client().local_sync().delete_job(&job.job_id).await?;
    assert_eq!(
        std::fs::read(share.join("after-restart.bin"))?,
        next_payload
    );
    assert_eq!(core.client().system_status().await?.device_id, identity);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    println!(
        "{prefix}{}",
        serde_json::json!({"verified":true,"ca":data["ca"],"leaf":data["leaf"]})
    );
    Ok(())
}

// The native endpoint serializer omits its false default. Preserve that raw
// omission while rejecting null, true and malformed values. This configuration
// check alone never attests SFTP server identity.
fn assert_disabled_insecure_tls_readback(endpoint: &StorageEndpoint) {
    assert!(matches!(
        endpoint.extra().get("insecureTls"),
        None | Some(serde_json::Value::Bool(false))
    ));
}

#[tokio::test]
async fn public_strict_storage_tls_flag_survives_create_update_and_restart() -> TestResult {
    use verysync_sidecar::{sync::LocalSyncJobPatch, Error};
    for protocol in [StorageProtocol::Sftp, StorageProtocol::WebDav] {
        let root = tempfile::Builder::new()
            .prefix("vs-strict-flag-")
            .tempdir()?
            .keep();
        let source = root.join("source");
        std::fs::create_dir(&source)?;
        std::fs::write(
            source.join("source.bin"),
            b"no implicit TLS configuration transfer",
        )?;
        let mut peer = if protocol == StorageProtocol::WebDav {
            storage_service::Service::start_https(&root)?
        } else {
            storage_service::Service::start(protocol, &root, Duration::ZERO)?
        };
        std::fs::write(
            peer.share.join("sentinel.bin"),
            b"destination-only TLS configuration sentinel",
        )?;
        let selected = storage_service::configured_target(
            peer.endpoint.endpoint(),
            serde_json::json!({"insecureTls":false}),
        )?;
        let mut other_fields = selected.endpoint().extra().clone();
        other_fields.remove("insecureTls");
        let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
        let identity = core.client().instance().device_id.clone();
        let job = core
            .client()
            .local_sync()
            .create_job(
                &CreateLocalSyncJob::new(
                    "explicit strict TLS flag",
                    verysync_sidecar::sync::StorageTarget::new(
                        verysync_sidecar::sync::StorageBackend::Basic(TargetPath::local(
                            verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap(),
                        )),
                        1,
                        verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
                    )?,
                    selected.clone(),
                    LocalSyncMode::MirrorAToB {
                        delete_extraneous: false,
                    },
                )?
                .enabled(false)
                .ignore_permissions(true),
            )
            .await?;
        assert!(!job.enabled);
        assert_disabled_insecure_tls_readback(&job.side_b);
        let bypass = core
            .client()
            .local_sync()
            .update_job(
                &job.job_id,
                &LocalSyncJobPatch::default().target_b(storage_service::configured_target(
                    peer.endpoint.endpoint(),
                    serde_json::json!({"insecureTls":true}),
                )?),
            )
            .await?;
        assert!(bypass.requested_fields_match);
        assert_eq!(
            bypass.configuration.side_b.extra().get("insecureTls"),
            Some(&serde_json::Value::Bool(true))
        );
        let strict = core
            .client()
            .local_sync()
            .update_job(
                &job.job_id,
                &LocalSyncJobPatch::default().target_b(selected.clone()),
            )
            .await?;
        assert!(strict.requested_fields_match);
        assert_disabled_insecure_tls_readback(&strict.configuration.side_b);
        crate::lifecycle::restart(&mut core).await?;
        let retained = core.client().local_sync().job(&job.job_id).await?;
        assert!(!retained.enabled);
        assert_eq!(retained.side_b.uri(), selected.endpoint().uri());
        assert_disabled_insecure_tls_readback(&retained.side_b);
        for (name, value) in &other_fields {
            assert!(
                retained.side_b.extra().get(name) == Some(value),
                "unselected endpoint field differs"
            );
        }
        if protocol == StorageProtocol::WebDav {
            let refusal = core
                .client()
                .local_sync()
                .probe_storage_endpoint(&verysync_sidecar::sync::StorageTarget::from_snapshot(
                    &retained.side_b,
                    verysync_sidecar::PathStyle::Unix,
                )?)
                .await
                .expect_err("omitted false default must not bypass untrusted certificates");
            let cause = match &refusal {
                Error::MutationOutcomeUnknown { source, .. } => source.as_ref(),
                error => error,
            };
            let response = match cause {
                Error::Api { response, .. } | Error::Http { response, .. } => response,
                error => {
                    return Err(format!("native certificate refusal required: {error:?}").into())
                }
            };
            assert!(String::from_utf8_lossy(response.body_bytes())
                .to_ascii_lowercase()
                .contains("certificate"));
        }
        assert_eq!(
            std::fs::read(source.join("source.bin"))?,
            b"no implicit TLS configuration transfer"
        );
        assert!(!peer.share.join("source.bin").exists());
        assert_eq!(
            std::fs::read(peer.share.join("sentinel.bin"))?,
            b"destination-only TLS configuration sentinel"
        );
        core.client().local_sync().delete_job(&job.job_id).await?;
        assert!(core.client().local_sync().jobs().await?.is_empty());
        assert_eq!(core.client().system_status().await?.device_id, identity);
        let exit = core
            .shutdown(verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
            ))
            .await
            .and_then(crate::lifecycle::confirmed_exit)?;
        assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
        peer.stop()?;
        std::fs::remove_dir_all(root)?;
        println!(
            "native strict storage flag evidence: {}",
            serde_json::json!({
            "protocol":format!("{protocol:?}"),"actual_create_and_readback":true,
            "actual_true_to_false_update_and_native_omission_preserved":true,
            "actual_same_identity_restart_and_other_endpoint_fields_preserved":true,
            "actual_no_implicit_transfer_or_unrelated_file_changes":true,
            "actual_webdav_untrusted_certificate_refused_after_restart":protocol == StorageProtocol::WebDav,
            "sftp_host_identity_attested":false,"actual_registration_removal_and_normal_owned_cleanup":true})
        );
    }
    Ok(())
}
