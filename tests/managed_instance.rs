//! Actual public managed startup, isolated state reuse and conflict protection.

#[path = "common/setting_dat.rs"]
pub mod setting_dat;
#[path = "common/net.rs"]
pub mod test_net;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::time::Duration;
use verysync_sidecar::{
    raw::RawMethod, raw::RawRequest, raw::RequestEffect, DeviceId, Error, LocalProgram,
    ManagedInstance, ManagedOptions, ManagementEndpoint, OperationCompletion, OperationOptions,
};

#[path = "common/env.rs"]
mod fixture_env;
use fixture_env::TestResult;

#[path = "managed_instance/managed_startup.rs"]
mod managed_startup;

fn source() -> TestResult<LocalProgram> {
    let path = PathBuf::from(
        std::env::var_os("VERYSYNC_TEST_BINARY")
            .ok_or("explicit private test binary is required")?,
    );
    Ok(
        LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(path)?)
            .expected_sha256(expected_sha256()?),
    )
}

fn expected_sha256() -> TestResult<[u8; 32]> {
    let hex = std::env::var("VERYSYNC_TEST_BINARY_SHA256")?;
    let sha = fixture_env::decode_sha256(&hex)?;
    Ok(sha)
}

fn options(program: LocalProgram, path: &std::path::Path) -> TestResult<ManagedOptions> {
    #[cfg(unix)]
    let endpoint = ManagementEndpoint::unix_socket(
        verysync_sidecar::LocalAbsolutePath::parse(path.join("gui.sock")).unwrap(),
    )?;
    #[cfg(windows)]
    let endpoint = {
        let listener = crate::test_net::bind_loopback_excluding_default()?;
        ManagementEndpoint::http(&format!("http://{}", listener.local_addr()?))?
    };
    Ok(ManagedOptions::new(
        program,
        verysync_sidecar::LocalAbsolutePath::parse(path).unwrap(),
        crate::test_net::managed_bind_target(path, &endpoint)?,
    )?
    .startup_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap()))
}

async fn start_checked(settings: ManagedOptions) -> verysync_sidecar::Result<ManagedInstance> {
    start_checked_stage("managed_start", settings).await
}

#[path = "common/license_diagnostic.rs"]
mod license_diagnostic;
#[path = "common/step_err.rs"]
mod step_err;

fn stage_diagnostic(
    state: &std::path::Path,
    omit_log: bool,
    stage: &'static str,
    role: &'static str,
    route: Option<&'static str>,
    error: &Error,
) -> String {
    let context = step_err::describe(stage, role, route, error);
    license_diagnostic::stage_detail(state, omit_log, &context, error)
}

async fn start_checked_stage(
    stage: &'static str,
    settings: ManagedOptions,
) -> verysync_sidecar::Result<ManagedInstance> {
    let state = settings.state_directory().to_owned();
    let kind = settings.management_endpoint().kind();
    let persistent =
        settings.lifetime_policy() == verysync_sidecar::managed::ManagedLifetime::Persistent;
    let started = std::time::Instant::now();
    ManagedInstance::start(settings).await.map_err(|failure| {
        let elapsed_ms = started.elapsed().as_millis();
        let error = failure.cause();
        // The canary is independently owned. Never inspect its log during cancellation.
        let omit_log = persistent || stage == "canary_start";
        eprintln!(
            "{} endpoint_kind={kind:?} dispatch={:?} elapsed_ms={elapsed_ms}",
            stage_diagnostic(&state, omit_log, stage, "core", None, error),
            failure.dispatch()
        );
        failure.into()
    })
}

async fn stop_via_explicit_management(instance: &mut ManagedInstance) -> TestResult {
    let request = RawRequest::new(
        RawMethod::Post,
        ["rest", "system", "shutdown"],
        RequestEffect::MayModify,
    )?;
    let response = instance.client().raw_request(request).await?;
    assert!((200..300).contains(&response.status()));
    let exit = tokio::time::timeout(Duration::from_secs(12), instance.wait_for_exit()).await??;
    assert_eq!(exit.code, Some(0));
    assert!(!exit.forced);
    Ok(())
}

#[tokio::test]
async fn start_authenticate_reuse_identity_and_reject_state_conflict() -> TestResult {
    let binary = source()?;
    #[cfg(unix)]
    let root = tempfile::Builder::new().prefix("vsm-").tempdir_in("/tmp")?;
    #[cfg(windows)]
    let root = tempfile::Builder::new().prefix("vsm-").tempdir()?;
    let path = root.path().join("state");
    let settings = options(binary, &path)?;
    let mut instance = start_checked(settings.clone()).await?;
    let identity = instance.client().instance().device_id.clone();
    assert_eq!(instance.client().version().await?.version, "v2.33.2");
    assert_eq!(instance.program_info().version, "v2.33.2");
    let status = instance.client().system_status().await?;
    assert_eq!(status.device_id, identity);
    assert_eq!(
        instance.program_info().sha256,
        <[u8; 32]>::from(Sha256::digest(std::fs::read(source()?.path())?))
    );
    let upstream_lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path.join("verysync.lock"))?;
    assert!(matches!(
        upstream_lock.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    let sample = path.join("managed-sample");
    std::fs::create_dir(&sample)?;
    std::fs::write(
        sample.join("retained.txt"),
        b"synthetic persistent managed data",
    )?;
    let sample_hash = Sha256::digest(std::fs::read(sample.join("retained.txt"))?);
    let folder_id = verysync_sidecar::FolderId::parse("managed-state-reuse")?;
    instance
        .client()
        .folders()
        .create(
            &verysync_sidecar::folders::CreateFolderOptions::new(
                folder_id.clone(),
                verysync_sidecar::TargetPath::local(
                    verysync_sidecar::LocalAbsolutePath::parse(&sample).unwrap(),
                ),
            )
            .paused(true),
        )
        .await?;
    let config_request =
        RawRequest::new(RawMethod::Get, ["rest", "config"], RequestEffect::ReadOnly)?;
    let original_config: serde_json::Value = serde_json::from_slice(
        instance
            .client()
            .raw_request(config_request.clone())
            .await?
            .body_bytes(),
    )?;
    let key_hash = Sha256::digest(std::fs::read(path.join("key.pem"))?);
    let cert_hash = Sha256::digest(std::fs::read(path.join("cert.pem"))?);
    assert!(matches!(
        ManagedInstance::start(settings.clone())
            .await
            .map_err(verysync_sidecar::Error::from),
        Err(Error::ManagedStateInUse { .. })
    ));
    instance.client().system_status().await?;
    stop_via_explicit_management(&mut instance).await?;
    drop(instance);
    println!(
        "official lock pathname removed after clean exit: {}",
        !path.join("verysync.lock").exists()
    );
    drop(upstream_lock);
    // The official process removes its lock pathname on clean exit. Open the
    // current pathname again; locking its old unlinked inode proves nothing.
    let upstream_lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path.join("verysync.lock"))?;
    std::fs::File::try_lock(&upstream_lock)?;
    let config_before_rejection = Sha256::digest(std::fs::read(path.join("setting.dat"))?);
    assert!(matches!(
        ManagedInstance::start(settings.clone())
            .await
            .map_err(verysync_sidecar::Error::from),
        Err(Error::ManagedStateInUse { .. })
    ));
    assert_eq!(
        Sha256::digest(std::fs::read(path.join("key.pem"))?),
        key_hash
    );
    assert_eq!(
        Sha256::digest(std::fs::read(path.join("setting.dat"))?),
        config_before_rejection
    );
    std::fs::File::unlock(&upstream_lock)?;
    drop(upstream_lock);
    let mut second = start_checked(settings).await?;
    assert_eq!(second.client().instance().device_id, identity);
    assert_eq!(
        Sha256::digest(std::fs::read(path.join("key.pem"))?),
        key_hash
    );
    assert_eq!(
        Sha256::digest(std::fs::read(path.join("cert.pem"))?),
        cert_hash
    );
    let reused_config: serde_json::Value = serde_json::from_slice(
        second
            .client()
            .raw_request(config_request.clone())
            .await?
            .body_bytes(),
    )?;
    assert_eq!(reused_config["devices"], original_config["devices"]);
    assert_eq!(reused_config["options"], original_config["options"]);
    assert_eq!(
        second.client().folders().get(&folder_id).await?.id,
        folder_id
    );
    assert_eq!(
        Sha256::digest(std::fs::read(sample.join("retained.txt"))?),
        sample_hash
    );
    stop_via_explicit_management(&mut second).await?;
    println!("public managed start evidence: {{\"fixed_program_checked\":true,\"authenticated_identity\":true,\"conflict_rejected\":true,\"first_instance_untouched\":true,\"identity_reused\":true,\"key_sha_unchanged\":true,\"cert_sha_unchanged\":true,\"actual_zero_exit\":true,\"upstream_lock_rejected_before_configuration\":true,\"folder_and_options_retained\":true,\"sample_sha_unchanged\":true}}");
    Ok(())
}

#[tokio::test]
async fn start_wrong_executable_checksum_never_generates_identity() -> TestResult {
    let binary = source()?.expected_sha256([0; 32]);
    #[cfg(unix)]
    let root = tempfile::Builder::new().prefix("vsm-").tempdir_in("/tmp")?;
    #[cfg(windows)]
    let root = tempfile::tempdir()?;
    let path = root.path().join("state");
    assert!(matches!(
        ManagedInstance::start(options(binary, &path)?)
            .await
            .map_err(verysync_sidecar::Error::from),
        Err(Error::InvalidArtifact { .. })
    ));
    assert!(!path.join("key.pem").exists());
    assert!(!path.join("cert.pem").exists());
    Ok(())
}

#[tokio::test]
async fn start_refuses_existing_application_state_without_rewriting_files() -> TestResult {
    let binary = source()?;
    #[cfg(unix)]
    let root = tempfile::Builder::new().prefix("vsm-").tempdir_in("/tmp")?;
    #[cfg(windows)]
    let root = tempfile::tempdir()?;
    let path = root.path();
    let canary = path.join("setting.dat");
    std::fs::write(
        &canary,
        b"synthetic existing application state; must stay untouched",
    )?;
    let before = Sha256::digest(std::fs::read(&canary)?);
    let result = ManagedInstance::start(options(binary, path)?)
        .await
        .map_err(verysync_sidecar::Error::from);
    assert!(matches!(
        result,
        Err(Error::UnmanagedState { .. } | Error::LocalIo { .. })
    ));
    assert_eq!(Sha256::digest(std::fs::read(&canary)?), before);
    assert!(!path.join(".verysync-sidecar-state").exists());
    assert!(!path.join(".verysync-sidecar-lease").exists());
    assert!(!path.join("key.pem").exists());
    Ok(())
}

#[path = "managed_instance/managed_pause.rs"]
mod managed_pause;

fn lifecycle_root() -> TestResult<tempfile::TempDir> {
    #[cfg(unix)]
    {
        Ok(tempfile::Builder::new().prefix("vss-").tempdir_in("/tmp")?)
    }
    #[cfg(windows)]
    {
        Ok(tempfile::Builder::new().prefix("vss-").tempdir()?)
    }
}

#[tokio::test]
async fn shutdown_confirms_exit_keeps_files_and_another_instance() -> TestResult {
    let root = lifecycle_root()?;
    let path_a = root.path().join("a");
    let path_b = root.path().join("b");
    let settings_a = options(source()?, &path_a)?;
    let mut first = start_checked(settings_a.clone()).await?;
    let mut other = start_checked(options(source()?, &path_b)?).await?;
    std::fs::write(path_a.join("retained.bin"), b"synthetic shutdown sample")?;
    let before = Sha256::digest(std::fs::read(path_a.join("retained.bin"))?);
    let identity = first.client().instance().device_id.clone();
    let exit = match first
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)
    {
        Ok(exit) => exit,
        Err(error) => {
            print_owned_group(first.process_id());
            return Err(error.into());
        }
    };
    assert_eq!(exit.code, Some(0));
    assert!(!exit.forced);
    assert!(exit.tree_stopped);
    assert_eq!(
        Sha256::digest(std::fs::read(path_a.join("retained.bin"))?),
        before
    );
    other.client().system_status().await?;
    let already = first
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(1)).unwrap(),
        ))
        .await?
        .original?;
    assert_eq!(already.code, Some(0));
    let mut reused = start_checked(settings_a).await?;
    assert_eq!(reused.client().instance().device_id, identity);
    if let Err(error) = reused
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)
    {
        print_owned_group(reused.process_id());
        return Err(error.into());
    }
    let other_pid = other.process_id();
    let forced = match other
        .force_stop(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap())
        .await
    {
        Ok(exit) => exit,
        Err(error) => {
            print_owned_group(other_pid);
            return Err(error.into());
        }
    };
    assert!(forced.forced && forced.tree_stopped);
    println!("public managed shutdown evidence: {{\"api_then_actual_zero_exit\":true,\"sample_sha_unchanged\":true,\"other_instance_untouched\":true,\"already_exited_observed\":true,\"state_lease_released\":true,\"identity_reused\":true,\"explicit_force_confirmed\":true}}");
    Ok(())
}

#[tokio::test]
async fn shutdown_timeout_retains_owner_until_the_real_root_resumes() -> TestResult {
    let root = lifecycle_root()?;
    let settings = options(source()?, &root.path().join("state"))?;
    let mut instance = start_checked(settings.clone()).await?;
    let paused = managed_pause::PausedRoot::new(instance.process_id())?;
    let start = std::time::Instant::now();
    let result = instance
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_millis(300)).unwrap(),
        ))
        .await
        .and_then(|report| report.original);
    assert!(matches!(result, Err(Error::Timeout { .. })), "{result:?}");
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(paused.is_paused()?);
    assert!(matches!(
        ManagedInstance::start(settings)
            .await
            .map_err(verysync_sidecar::Error::from),
        Err(Error::ManagedStateInUse { .. })
    ));
    drop(paused);
    // Direct Linux/Windows inner mode freezes the API itself. macOS freezes
    // its monitor while the worker can acknowledge the shutdown request.
    #[cfg(any(target_os = "linux", windows))]
    let exit = crate::lifecycle::shutdown(&mut instance).await?;
    #[cfg(not(any(target_os = "linux", windows)))]
    let exit = tokio::time::timeout(Duration::from_secs(10), instance.wait_for_exit()).await??;
    assert_eq!(exit.code, Some(0));
    assert!(!exit.forced && exit.tree_stopped);
    println!("public managed shutdown timeout evidence: {{\"real_root_suspended\":true,\"deadline_returned\":true,\"no_implicit_force\":true,\"state_still_exclusive\":true,\"resume_then_actual_zero_exit\":true}}");
    Ok(())
}

#[tokio::test]
async fn shutdown_management_failure_does_not_force_the_owned_instance() -> TestResult {
    let root = lifecycle_root()?;
    let settings = options(source()?, &root.path().join("state"))?;
    let mut instance = start_checked(settings.clone()).await?;
    let query = RawRequest::new(
        RawMethod::Get,
        ["rest", "config", "gui"],
        RequestEffect::ReadOnly,
    )?;
    let response = instance.client().raw_request(query).await?;
    assert!((200..300).contains(&response.status()));
    let mut gui: serde_json::Value = serde_json::from_slice(response.body_bytes())?;
    assert_eq!(gui["enabled"], true);
    // Deliberately invalidate this test instance's retained API credential.
    // A platform may reload the listener or reject the old key in place. Both
    // must retain process ownership, with the actual failure category exposed.
    gui["apiKey"] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into();
    let patch = RawRequest::new(
        RawMethod::Patch,
        ["rest", "config", "gui"],
        RequestEffect::MayModify,
    )?
    .json_body(&gui)?;
    let setup_response = match instance.client().raw_request(patch).await {
        Ok(response) => {
            assert!((200..300).contains(&response.status()));
            "acknowledged"
        }
        Err(Error::MutationOutcomeUnknown { .. }) => "outcome_unknown",
        Err(error) => return Err(error.into()),
    };
    // GUI reload can close the connection before its response is complete.
    // Never retry this write or infer application from an unknown outcome.
    // Independently reconcile the exact synthetic key in this private state.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let applied = crate::setting_dat::read(instance.state_directory()).is_ok_and(|config| {
            crate::setting_dat::credential(&config)
                .is_ok_and(|key| Some(key) == gui["apiKey"].as_str())
        });
        if applied {
            break;
        }
        if std::time::Instant::now() >= deadline {
            return Err("private GUI setup was not independently persisted".into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match instance.client().version().await {
            Err(
                Error::Transport { .. } | Error::Authentication { .. } | Error::AccessDenied { .. },
            ) => break,
            Ok(_) if std::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await
            }
            other => {
                return Err(
                    format!("retained management credential did not fail: {other:?}").into(),
                )
            }
        }
    }
    let result = instance
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(2)).unwrap(),
        ))
        .await
        .and_then(|report| report.original);
    let failure_kind = match result {
        Err(Error::Transport { .. }) => "transport",
        Err(Error::Authentication { .. } | Error::AccessDenied { .. }) => "authentication",
        other => {
            return Err(
                format!("shutdown did not expose the actual management failure: {other:?}").into(),
            )
        }
    };
    let paused = managed_pause::PausedRoot::new(instance.process_id())?;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(paused.is_paused()?);
    assert!(matches!(
        ManagedInstance::start(settings)
            .await
            .map_err(verysync_sidecar::Error::from),
        Err(Error::ManagedStateInUse { .. })
    ));
    assert!(verysync_sidecar::NonZeroTimeout::new(Duration::ZERO).is_err());
    assert!(paused.is_paused()?);
    drop(paused);
    let exit = instance
        .force_stop(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap())
        .await?;
    assert!(exit.forced && exit.tree_stopped);
    println!("public managed shutdown failure evidence: {{\"actual_management_credential_changed\":true,\"setup_configuration_independently_persisted\":true,\"setup_response_kind\":\"{setup_response}\",\"typed_failure_kind\":\"{failure_kind}\",\"retained_root_still_alive\":true,\"state_still_exclusive\":true,\"invalid_deadline_did_not_stop\":true,\"force_requires_explicit_call\":true}}");
    Ok(())
}

#[cfg(unix)]
fn print_owned_group(pid: u32) {
    if let Ok(output) = std::process::Command::new("/bin/ps")
        .args(["-A", "-o", "pid=,ppid=,pgid=,stat=,comm="])
        .output()
    {
        if !output.status.success() {
            eprintln!(
                "own ps observation failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        for row in String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| {
                line.split_whitespace()
                    .nth(2)
                    .and_then(|value| value.parse::<u32>().ok())
                    == Some(pid)
            })
        {
            eprintln!("owned exit group observation: {row}");
        }
    }
}
#[cfg(not(unix))]
fn print_owned_group(_pid: u32) {}

#[tokio::test]
async fn restart_preserves_identity_folders_settings_and_samples() -> TestResult {
    let root = lifecycle_root()?;
    let baseline = managed_ui::observe(None, root.path(), "before managed start").await?;
    let path = root.path().join("state");
    let mut instance = start_checked(options(source()?, &path)?).await?;
    let started_ui = managed_ui::observe(
        Some(instance.process_id()),
        root.path(),
        "after managed start",
    )
    .await?;
    println!("public managed startup UI observation: {started_ui}");
    managed_ui::assert_background(&baseline, &started_ui)?;
    if let Err(error) = instance.client().system_status().await {
        eprintln!(
            "management after native probe: {error:?}; source={:?}",
            std::error::Error::source(&error)
        );
        let exit = tokio::time::timeout(Duration::from_millis(250), instance.wait_for_exit()).await;
        eprintln!("actual owner exit observation after probe failure: {exit:?}");
        let fresh_read = instance.client().system_status().await;
        eprintln!("separate diagnostic read after first failure: {fresh_read:?}");
        return Err(error.into());
    }
    let old_pid = instance.process_id();
    let identity = instance.client().instance().device_id.clone();
    let key_hash = Sha256::digest(std::fs::read(path.join("key.pem"))?);
    let cert_hash = Sha256::digest(std::fs::read(path.join("cert.pem"))?);
    let sample = path.join("restart-sample");
    std::fs::create_dir(&sample)?;
    std::fs::write(sample.join("data.bin"), b"synthetic restart data")?;
    let sample_hash = Sha256::digest(std::fs::read(sample.join("data.bin"))?);
    let folder_id = verysync_sidecar::FolderId::parse("restart-retained")?;
    instance
        .client()
        .folders()
        .create(
            &verysync_sidecar::folders::CreateFolderOptions::new(
                folder_id.clone(),
                verysync_sidecar::TargetPath::local(
                    verysync_sidecar::LocalAbsolutePath::parse(&sample).unwrap(),
                ),
            )
            .paused(true),
        )
        .await?;
    let read_config = RawRequest::new(RawMethod::Get, ["rest", "config"], RequestEffect::ReadOnly)?;
    let before: serde_json::Value = serde_json::from_slice(
        instance
            .client()
            .raw_request(read_config.clone())
            .await?
            .body_bytes(),
    )?;
    assert!(verysync_sidecar::NonZeroTimeout::new(Duration::ZERO).is_err());
    assert_eq!(instance.process_id(), old_pid);
    instance.client().system_status().await?;
    instance
        .restart(
            None,
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap(),
            ),
        )
        .await?
        .transition
        .expect("restart must reach authenticated readiness");
    let restarted_ui = managed_ui::observe(
        Some(instance.process_id()),
        root.path(),
        "after managed restart",
    )
    .await?;
    managed_ui::assert_background(&baseline, &restarted_ui)?;
    println!(
        "public managed UI observation: {}",
        serde_json::json!({"start":started_ui,"restart":restarted_ui,"browser_scope":"visible windows of named common browsers in the current native session; no titles captured"})
    );
    assert_ne!(instance.process_id(), old_pid);
    assert_eq!(instance.client().instance().device_id, identity);
    assert_eq!(instance.client().version().await?.version, "v2.33.2");
    assert_eq!(instance.client().system_status().await?.device_id, identity);
    assert_eq!(
        Sha256::digest(std::fs::read(path.join("key.pem"))?),
        key_hash
    );
    assert_eq!(
        Sha256::digest(std::fs::read(path.join("cert.pem"))?),
        cert_hash
    );
    assert_eq!(
        Sha256::digest(std::fs::read(sample.join("data.bin"))?),
        sample_hash
    );
    assert!(instance.client().folders().get(&folder_id).await?.paused);
    let after: serde_json::Value = serde_json::from_slice(
        instance
            .client()
            .raw_request(read_config.clone())
            .await?
            .body_bytes(),
    )?;
    assert_eq!(after["devices"], before["devices"]);
    assert_eq!(after["options"], before["options"]);
    assert!(before["gui"]["apiKey"]
        .as_str()
        .is_some_and(|key| !key.is_empty()));
    assert_eq!(after["gui"]["apiKey"], before["gui"]["apiKey"]);
    instance
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    println!("public managed restart evidence: {{\"invalid_deadline_no_effect\":true,\"new_process_generation\":true,\"authenticated_same_identity\":true,\"actual_management_ready\":true,\"key_sha_unchanged\":true,\"cert_sha_unchanged\":true,\"folder_retained\":true,\"devices_and_options_unchanged\":true,\"sample_sha_unchanged\":true,\"api_key_unchanged\":true}}");
    Ok(())
}

#[tokio::test]
async fn managed_restart_workflow_keeps_shutdown_evidence_and_rejects_replaced_identity(
) -> TestResult {
    use verysync_sidecar::operation::OperationNextStep;
    let root = tempfile::Builder::new().prefix("vss-r30-").tempdir()?;
    let private = root.path().join("owned");
    let program = source()?;
    let mut core = start_checked(options(program.clone(), &private)?).await?;
    let original_generation = core.control_generation();
    let original_device = core.client().instance().device_id.clone();
    let retained = root.path().join("retained.bin");
    let sample = b"owned restart workflow retains this sample";
    std::fs::write(&retained, sample)?;
    let plan = || {
        OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(35)).unwrap(),
        )
    };
    let incorrect = LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(program.path())?)
        .expected_sha256([0; 32]);
    let partial = core.restart(Some(incorrect), plan()).await?;
    assert_eq!(
        partial.completion(),
        OperationCompletion::PartiallyCompleted
    );
    let summary = partial.operation_summary();
    assert_eq!(summary.completion, OperationCompletion::PartiallyCompleted);
    assert_eq!(summary.next_step, OperationNextStep::ReadCurrentState);
    assert!(summary.effect.exit.is_some() && summary.effect.transition.is_none());
    assert!(summary.effect.startup_attempted);
    println!("Original exit with new readiness unconfirmed: {summary:?}");
    assert!(partial.startup_attempted);
    assert!(matches!(
        partial.startup_error,
        Some(Error::InvalidArtifact { .. })
    ));
    assert!(partial.shutdown.request.dispatched);
    let ended = partial
        .shutdown
        .confirmed_exit()
        .ok_or("original tree did not exit")?;
    assert_eq!(ended.code, Some(0));
    assert_eq!(core.control_generation(), original_generation);

    let generation_file = private.join(".verysync-sidecar-generation");
    let record_before = std::fs::read(&generation_file)?;
    let identity_file = private.join(".verysync-sidecar-identity");
    let original_recorded_id = std::fs::read(&identity_file)?;
    let foreign =
        DeviceId::parse("BAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA")?;
    assert_ne!(foreign, original_device);
    std::fs::write(&identity_file, foreign.as_str())?;
    let refused = core.restart(Some(program.clone()), plan()).await?;
    assert_eq!(
        refused.completion(),
        OperationCompletion::PartiallyCompleted
    );
    assert_eq!(
        refused.operation_summary().next_step,
        OperationNextStep::VerifyTarget
    );
    assert!(!refused.shutdown.request.dispatched);
    assert!(
        matches!(refused.startup_error, Some(Error::IdentityMismatch { expected, actual, .. })
        if expected == original_device && actual == foreign)
    );
    assert_eq!(std::fs::read(&generation_file)?, record_before);
    assert_eq!(std::fs::read(&identity_file)?, foreign.as_str().as_bytes());

    std::fs::write(&identity_file, original_recorded_id)?;
    let ready = core.restart(None, plan()).await?;
    assert_eq!(ready.completion(), OperationCompletion::Completed);
    let summary = ready.operation_summary();
    assert_eq!(summary.next_step, OperationNextStep::Done);
    assert!(summary.effect.exit.is_some() && summary.effect.transition.is_some());
    println!("Original exit and new readiness verified: {summary:?}");
    assert!(!ready.shutdown.request.dispatched);
    assert!(ready.startup_attempted);
    assert_eq!(core.client().instance().device_id, original_device);
    assert_ne!(core.control_generation(), original_generation);
    let transition = ready
        .transition
        .ok_or("expected ready process transition")?;
    assert_eq!(
        transition.current_program.sha256,
        transition.previous_program.sha256
    );
    assert_eq!(std::fs::read(retained)?, sample);
    let stopped = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(
        stopped.tree_stopped
            && stopped.state_released
            && !stopped.forced
            && stopped.code == Some(0)
    );
    drop(core);
    root.close()?;
    println!(
        "managed restart workflow {}",
        serde_json::json!({
            "kept_original_shutdown_after_pinned_startup_refusal":true,
            "changed_identity_refused_without_replacing_generation_record":true,
            "fresh_authorized_ready_path_reused_only_original_state":true,
            "additional_shutdown_requests_after_original_exit":0,
            "sample_preserved":true,"owned_cleanup":true
        })
    );
    Ok(())
}

#[tokio::test]
async fn restart_rejects_changed_program_and_readiness_timeout_then_can_retry() -> TestResult {
    let root = lifecycle_root()?;
    #[cfg(windows)]
    let copy = root.path().join("restart-engine.exe");
    #[cfg(unix)]
    let copy = root.path().join("restart-engine");
    let selected = source()?;
    std::fs::copy(selected.path(), &copy)?;
    let checksum: [u8; 32] = Sha256::digest(std::fs::read(&copy)?).into();
    let listener = crate::test_net::bind_loopback_excluding_default()?;
    let address = listener.local_addr()?;
    let endpoint = ManagementEndpoint::http(&format!("http://{address}"))?;
    drop(listener);
    let state = root.path().join("state");
    let settings = ManagedOptions::new(
        LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(&copy)?)
            .expected_sha256(checksum),
        verysync_sidecar::LocalAbsolutePath::parse(&state).unwrap(),
        crate::test_net::managed_bind_target(&state, &endpoint)?,
    )?;
    let mut instance = start_checked(settings).await?;
    assert!(managed_startup::inventory(&copy)
        .await?
        .contains(&instance.process_id()));
    let identity = instance.client().instance().device_id.clone();
    instance
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    std::fs::write(
        &copy,
        b"synthetic changed executable, rejected before launch",
    )?;
    let rejected = instance
        .restart(
            None,
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap(),
            ),
        )
        .await?;
    assert!(rejected.transition.is_none());
    assert!(
        matches!(rejected.startup_error, Some(Error::InvalidArtifact { .. })),
        "{rejected:?}"
    );
    assert_eq!(instance.wait_for_exit().await?.code, Some(0));
    std::fs::copy(selected.path(), &copy)?;
    // Occupy only the exact explicit endpoint after its old owner has stopped.
    // The new core cannot become authenticated/ready; no false success is allowed.
    let blocker = std::net::TcpListener::bind(address)?;
    let not_ready = instance
        .restart(
            None,
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(2)).unwrap(),
            ),
        )
        .await?;
    assert!(not_ready.transition.is_none());
    assert!(
        matches!(
            not_ready.startup_error,
            Some(Error::Timeout { .. } | Error::ManagedProcessExited { .. })
        ),
        "{not_ready:?}"
    );
    assert_eq!(instance.wait_for_exit().await?.code, Some(0));
    drop(blocker);
    // This is an explicit retry after the failed startup's own cleanup. Lease
    // availability chooses when to retry; it is not presented as exit proof.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let lease = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(state.join(".verysync-sidecar-lease"))?;
        match lease.try_lock() {
            Ok(()) => {
                break;
            }
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
        }
        if std::time::Instant::now() >= deadline {
            return Err("failed restart retained its lease past cleanup bound".into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    instance
        .restart(
            None,
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap(),
            ),
        )
        .await?
        .transition
        .expect("restart must reach authenticated readiness");
    assert_eq!(instance.client().instance().device_id, identity);
    instance.client().system_status().await?;
    instance
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    let python = crate::test_scripts::python();
    let cleanup = std::process::Command::new(python)
        .arg(crate::test_scripts::directory().join("verify-owned-processes.py"))
        .arg("check-cleanup")
        .env("VERYSYNC_TEST_BINARY", &copy)
        .output()?;
    assert!(
        cleanup.status.success(),
        "private copied-program cleanup was not confirmed: {}",
        String::from_utf8_lossy(&cleanup.stderr)
    );
    println!("public managed restart failure evidence: {{\"changed_program_rejected_before_execution\":true,\"old_exit_observation_retained\":true,\"occupied_endpoint_not_reported_ready\":true,\"explicit_retry_authenticated_same_identity\":true,\"final_actual_zero_exit\":true,\"private_copied_program_no_processes\":true}}");
    Ok(())
}

#[path = "common/managed_ui.rs"]
mod managed_ui;

#[tokio::test]
async fn restart_stop_timeout_retains_the_old_owner_without_a_second_start() -> TestResult {
    let root = lifecycle_root()?;
    let settings = options(source()?, &root.path().join("state"))?;
    let mut instance = start_checked(settings.clone()).await?;
    let old_pid = instance.process_id();
    let identity = instance.client().instance().device_id.clone();
    let paused = managed_pause::PausedRoot::new(old_pid)?;
    let result = instance
        .restart(
            None,
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_millis(300)).unwrap(),
            ),
        )
        .await?;
    assert!(!result.startup_attempted && result.transition.is_none());
    assert!(
        matches!(result.shutdown.original, Err(Error::Timeout { .. })),
        "{result:?}"
    );
    assert_eq!(instance.process_id(), old_pid);
    assert!(paused.is_paused()?);
    assert!(matches!(
        ManagedInstance::start(settings)
            .await
            .map_err(verysync_sidecar::Error::from),
        Err(Error::ManagedStateInUse { .. })
    ));
    drop(paused);
    #[cfg(not(any(target_os = "linux", windows)))]
    let old_exit =
        tokio::time::timeout(Duration::from_secs(10), instance.wait_for_exit()).await??;
    #[cfg(any(target_os = "linux", windows))]
    let old_exit = instance
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::from_secs(10)?,
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert_eq!(old_exit.code, Some(0));
    assert!(!old_exit.forced && old_exit.tree_stopped);
    instance
        .restart(
            None,
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap(),
            ),
        )
        .await?
        .transition
        .expect("restart must reach authenticated readiness");
    assert_eq!(instance.client().system_status().await?.device_id, identity);
    instance
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    println!("public managed restart stop-timeout evidence: {{\"actual_root_paused\":true,\"deadline_not_success\":true,\"old_owner_and_pid_retained\":true,\"state_still_exclusive\":true,\"no_implicit_force_or_second_start\":true,\"explicit_retry_authenticated\":true}}");
    Ok(())
}

#[tokio::test]
async fn supervisor_records_real_capture_reset_and_keeps_management_responsive() -> TestResult {
    use std::io::Write;
    use verysync_sidecar::managed::ManagedLogHealth;

    let root = tempfile::Builder::new().prefix("vlh-").tempdir()?;
    let mut instance = start_checked(options(source()?, &root.path().join("c"))?).await?;
    let state = instance.state_directory().to_owned();
    let identity = instance.client().instance().device_id.clone();
    let capture = state.join(".verysync-sidecar-core.log");
    let outcome = async {
        let counters = instance.log_health().ok_or("missing caller-owned log summary")?;
        let before = counters.successful_truncations;
        let fixture = vec![b'X'; ManagedLogHealth::CHECK_THRESHOLD_BYTES as usize + 4096];
        std::fs::OpenOptions::new().append(true).open(&capture)?.write_all(&fixture)?;
        let recovered = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(status) = instance.log_health() {
                    if status.successful_truncations > before {
                        return status;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await?;
        assert_eq!(recovered.last_attempt_succeeded, Some(true));
        assert!(std::fs::metadata(&capture)?.len() < ManagedLogHealth::CHECK_THRESHOLD_BYTES);
        assert_eq!(instance.client().system_status().await?.device_id, identity);
        assert!(!format!("{recovered:?}").contains("XXXXXXXX"));
        println!("native log supervisor reset the actual private capture and retained management identity");
        TestResult::Ok(())
    }.await;
    let exit = instance
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced);
    root.close()?;
    outcome
}

#[path = "common/test_scripts.rs"]
pub mod test_scripts;

#[path = "common/lifecycle.rs"]
pub mod lifecycle;
