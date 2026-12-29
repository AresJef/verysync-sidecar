//! Real cancellation boundaries, independent inventory and explicit recovery.

use super::{lifecycle_root, options, source, start_checked, TestResult};
use sha2::{Digest, Sha256};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use verysync_sidecar::{LocalProgram, ManagedInstance, ManagedOptions, ManagementEndpoint};

struct StartupCase {
    // Keep failures private for diagnosis. Successful cases explicitly remove
    // only their own temp root after exact-program exit has been confirmed.
    root: PathBuf,
    binary: PathBuf,
    state: PathBuf,
    settings: ManagedOptions,
    blocker: Option<TcpListener>,
}

impl StartupCase {
    fn blocked() -> TestResult<Self> {
        let root = lifecycle_root()?.keep();
        #[cfg(windows)]
        let binary = root.join("cancel-engine.exe");
        #[cfg(unix)]
        let binary = root.join("cancel-engine");
        std::fs::copy(source()?.path(), &binary)?;
        let sha = super::expected_sha256()?;
        if Sha256::digest(std::fs::read(&binary)?).as_slice() != sha {
            return Err("cancel-engine digest mismatch".into());
        }
        let blocker = crate::test_net::bind_loopback_excluding_default()?;
        let endpoint = ManagementEndpoint::http(&format!("http://{}", blocker.local_addr()?))?;
        let state = root.join("state");
        let settings = ManagedOptions::new(
            LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(&binary)?)
                .expected_sha256(sha),
            verysync_sidecar::LocalAbsolutePath::parse(&state).unwrap(),
            verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
                endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(endpoint).unwrap(),
                local_api: verysync_sidecar::managed::HttpLocalApiPolicy::Preserve,
            },
        )?
        .startup_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap());
        Ok(Self {
            root,
            binary,
            state,
            settings,
            blocker: Some(blocker),
        })
    }

    fn unblock(&mut self) {
        self.blocker.take();
    }

    async fn cleanup(self) -> TestResult {
        wait_no_processes(&self.binary).await?;
        remove_case_root_with(
            &self.root,
            cfg!(windows),
            || std::fs::remove_dir_all(&self.root),
            tokio::time::sleep,
        )
        .await
    }
}

async fn remove_case_root_with<F: std::future::Future<Output = ()>>(
    root: &Path,
    retry_sharing_violation: bool,
    mut remove: impl FnMut() -> std::io::Result<()>,
    mut sleep: impl FnMut(Duration) -> F,
) -> TestResult {
    // Match fs_safe::sharing_delay while Windows releases the exited image.
    const DELAYS_MS: [u64; 8] = [10, 25, 50, 100, 200, 400, 600, 1000];
    let mut retries = 0;
    while let Err(error) = remove() {
        if retry_sharing_violation && error.raw_os_error() == Some(32) {
            if let Some(&delay) = DELAYS_MS.get(retries) {
                sleep(Duration::from_millis(delay)).await;
                retries += 1;
                continue;
            }
        }
        return Err(format!(
            "Failed to remove startup case directory {root:?} after {} attempt(s): {error}",
            retries + 1
        )
        .into());
    }
    Ok(())
}

#[tokio::test]
async fn case_root_retries_only_bounded_windows_sharing_violations() {
    let root = Path::new("synthetic-startup-case");
    for (enabled, code, failures, expected_attempts) in [
        (true, 32, 2, 3),
        (true, 5, 1, 1),
        (true, 32, 9, 9),
        (false, 32, 1, 1),
    ] {
        let mut attempts = 0;
        let mut delays = Vec::new();
        let result = remove_case_root_with(
            root,
            enabled,
            || {
                attempts += 1;
                if attempts <= failures {
                    return Err(std::io::Error::from_raw_os_error(code));
                }
                Ok(())
            },
            |delay| {
                delays.push(delay.as_millis());
                std::future::ready(())
            },
        )
        .await;
        assert_eq!(attempts, expected_attempts);
        assert_eq!(
            delays,
            [10, 25, 50, 100, 200, 400, 600, 1000][..attempts - 1]
        );
        if attempts > failures {
            result.unwrap();
        } else {
            let message = result.unwrap_err().to_string();
            assert!(message.contains("synthetic-startup-case"));
            assert!(message.contains(&format!("{attempts} attempt")));
            assert!(message.contains(&std::io::Error::from_raw_os_error(code).to_string()));
        }
    }
}

fn inventory_blocking(binary: &Path) -> TestResult<Vec<u32>> {
    let python = crate::test_scripts::python();
    let output = Command::new(python)
        .arg(crate::test_scripts::directory().join("verify-owned-processes.py"))
        .arg("list-owned-processes")
        .env("VERYSYNC_TEST_BINARY", binary)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "exact private process inventory failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    value["pids"]
        .as_array()
        .ok_or("process list missing")?
        .iter()
        .map(|pid| {
            pid.as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .filter(|value| *value != 0)
                .ok_or_else(|| "process ID invalid".into())
        })
        .collect()
}

pub(super) async fn inventory(binary: &Path) -> TestResult<Vec<u32>> {
    let binary = binary.to_owned();
    tokio::task::spawn_blocking(move || inventory_blocking(&binary)).await?
}

async fn core_created(binary: &Path, state: &Path) -> TestResult<Vec<u32>> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        // Fresh state is marked configured after the last metadata helper exits.
        // The exact-image PID then identifies the core even before its first log flush.
        if state.join(".verysync-sidecar-configured").try_exists()? {
            let pids = inventory(binary).await?;
            if !pids.is_empty() {
                return Ok(pids);
            }
        }
        if Instant::now() >= deadline {
            return Err("actual core was not observed before readiness".into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_no_processes(binary: &Path) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        if inventory(binary).await?.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("cancelled startup left an exact private program process alive".into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_state_available(state: &Path) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let lease = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(state.join(".verysync-sidecar-lease"))?;
        match lease.try_lock() {
            Ok(()) => {
                return Ok(());
            }
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
        }
        if Instant::now() >= deadline {
            return Err("cleanup did not release its private state lease".into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn private_identity(state: &Path) -> TestResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    Ok((
        std::fs::read(state.join(".verysync-sidecar-identity"))?,
        Sha256::digest(std::fs::read(state.join("key.pem"))?).to_vec(),
        Sha256::digest(std::fs::read(state.join("cert.pem"))?).to_vec(),
    ))
}

#[tokio::test]
async fn cancelled_start_after_actual_core_creation_cleans_and_retries_same_identity() -> TestResult
{
    cancelled_start_case(false).await
}

#[tokio::test]
async fn managed_start_separates_created_from_ready_and_keeps_legacy_cause() -> TestResult {
    use verysync_sidecar::{operation::OperationDispatch, Error};
    let mut case = StartupCase::blocked()?;
    let mut pending = Box::pin(ManagedInstance::start(
        case.settings.clone().startup_timeout(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(18)).unwrap(),
        ),
    ));
    tokio::select! {
        result = &mut pending => return Err(format!("startup ended before independent creation was observed: {result:?}").into()),
        pids = core_created(&case.binary, &case.state) => assert!(!pids?.is_empty()),
    }
    let identity = private_identity(&case.state)?;
    let error = pending
        .await
        .expect_err("the held address cannot verify readiness");
    assert_eq!(error.dispatch(), OperationDispatch::Dispatched);
    assert!(matches!(
        error.cause(),
        Error::Timeout { .. } | Error::ManagedProcessExited { .. }
    ));
    let source = std::error::Error::source(&error)
        .and_then(|cause| cause.downcast_ref::<Error>())
        .expect("startup must retain its SDK cause");
    assert!(std::ptr::eq(source, error.cause()));
    println!("workflow already created: {error}");
    wait_no_processes(&case.binary).await?;
    wait_state_available(&case.state).await?;
    assert!(
        private_identity(&case.state)? == identity,
        "private identity mismatch"
    );
    case.unblock();
    let mut core = ManagedInstance::start(case.settings.clone()).await?;
    assert!(inventory(&case.binary).await?.contains(&core.process_id()));
    assert!(
        core.client().instance().device_id.as_str().as_bytes() == identity.0,
        "private identity mismatch"
    );
    println!("workflow ready: The owned core authenticated on its selected endpoint.");
    core.shutdown(verysync_sidecar::OperationOptions::new(
        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
    ))
    .await
    .and_then(crate::lifecycle::confirmed_exit)?;
    drop(core);
    case.cleanup().await?;
    Ok(())
}

#[tokio::test]
async fn cancelled_persistent_start_before_authenticated_commit_still_cleans_exact_core(
) -> TestResult {
    cancelled_start_case(true).await
}

async fn cancelled_start_case(persistent: bool) -> TestResult {
    let case = StartupCase::blocked()?;
    let original = source()?;
    let copy = case.binary.clone();
    // Join the inner case even on panic before inspecting both executable paths.
    let result = tokio::spawn(cancelled_start_inner(case, persistent)).await;
    let (first, second) =
        tokio::join!(wait_no_processes(original.path()), wait_no_processes(&copy));
    first?;
    second?;
    result??.cleanup().await?;
    let label = if persistent {
        "cancelled persistent startup"
    } else {
        "cancelled startup"
    };
    println!("public {label} evidence: {{\"actual_private_core_pids_observed\":true,\"future_dropped_before_readiness\":true,\"independent_exact_processes_gone\":true,\"identity_key_certificate_retained\":true,\"sample_sha_retained\":true,\"other_instance_untouched\":true,\"explicit_retry_authenticated_same_identity\":true}}");
    Ok(())
}

async fn cancelled_start_inner(mut case: StartupCase, persistent: bool) -> TestResult<StartupCase> {
    if persistent {
        case.settings = case
            .settings
            .clone()
            .lifetime(verysync_sidecar::managed::ManagedLifetime::Persistent);
    }
    let canary_root = lifecycle_root()?;
    let canary_state = canary_root.path().join("state");
    let mut canary =
        super::start_checked_stage("canary_start", options(source()?, &canary_state)?).await?;
    let canary_id = canary.client().instance().device_id.clone();
    let mut pending = Box::pin(ManagedInstance::start(case.settings.clone()));
    let seen = tokio::select! {
        result = &mut pending => return Err(format!("startup ended before the actual cancellation boundary: {result:?}").into()),
        pids = core_created(&case.binary, &case.state) => pids?,
    };
    assert!(!seen.is_empty());
    let identity = private_identity(&case.state)?;
    let sample = case.state.join("retained-sample.bin");
    std::fs::write(&sample, b"synthetic startup cancellation sample")?;
    let sample_sha = Sha256::digest(std::fs::read(&sample)?);
    drop(pending);
    wait_no_processes(&case.binary).await?;
    wait_state_available(&case.state).await?;
    assert!(
        private_identity(&case.state)? == identity,
        "private identity mismatch"
    );
    assert_eq!(Sha256::digest(std::fs::read(&sample)?), sample_sha);
    assert_eq!(
        canary
            .client()
            .system_status()
            .await
            .inspect_err(|e| eprintln!(
                "{}",
                super::stage_diagnostic(
                    &canary_state,
                    true,
                    "canary_liveness",
                    "canary",
                    Some("/rest/system/status"),
                    e
                )
            ))?
            .device_id,
        canary_id
    );
    case.unblock();
    let mut retried = super::start_checked_stage(
        "retried_start",
        case.settings
            .clone()
            .lifetime(verysync_sidecar::managed::ManagedLifetime::CallerOwned),
    )
    .await?;
    assert!(inventory(&case.binary)
        .await?
        .contains(&retried.process_id()));
    assert!(
        retried.client().instance().device_id.as_str().as_bytes() == identity.0,
        "private identity mismatch"
    );
    assert!(
        private_identity(&case.state)? == identity,
        "private identity mismatch"
    );
    assert_eq!(Sha256::digest(std::fs::read(&sample)?), sample_sha);
    retried
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(|report| crate::lifecycle::confirmed_exit_stage("retried_shutdown", report))
        .inspect_err(|e| {
            eprintln!(
                "{}",
                super::stage_diagnostic(&case.state, false, "retried_shutdown", "retried", None, e)
            )
        })?;
    drop(retried);
    canary
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(|report| crate::lifecycle::confirmed_exit_stage("canary_shutdown", report))
        .inspect_err(|e| {
            eprintln!(
                "{}",
                super::stage_diagnostic(&canary_state, true, "canary_shutdown", "canary", None, e)
            )
        })?;
    drop(canary);
    Ok(case)
}

#[tokio::test]
async fn cancelled_start_by_caller_deadline_releases_actual_created_processes() -> TestResult {
    let mut case = StartupCase::blocked()?;
    let mut pending = Box::pin(ManagedInstance::start(case.settings.clone()));
    tokio::select! {
        result = &mut pending => return Err(format!("startup ended before the caller deadline boundary: {result:?}").into()),
        pids = core_created(&case.binary, &case.state) => assert!(!pids?.is_empty()),
    }
    let identity = private_identity(&case.state)?;
    // Owning the future matters: timeout drops it, rather than merely ceasing to
    // await a detached JoinHandle whose task would still own its startup.
    let timed = tokio::time::timeout(Duration::from_millis(150), pending).await;
    assert!(
        timed.is_err(),
        "startup unexpectedly completed before the caller deadline"
    );
    wait_no_processes(&case.binary).await?;
    wait_state_available(&case.state).await?;
    assert!(
        private_identity(&case.state)? == identity,
        "private identity mismatch"
    );
    case.unblock();
    let mut retried = start_checked(case.settings.clone()).await?;
    assert!(inventory(&case.binary)
        .await?
        .contains(&retried.process_id()));
    assert!(
        retried.client().instance().device_id.as_str().as_bytes() == identity.0,
        "private identity mismatch"
    );
    retried
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    drop(retried);
    case.cleanup().await?;
    println!("public caller startup deadline evidence: {{\"actual_core_observed\":true,\"owned_future_deadline_elapsed\":true,\"independent_process_exit_confirmed\":true,\"partial_state_retained\":true,\"explicit_retry_ready\":true}}");
    Ok(())
}

#[tokio::test]
async fn cancelled_start_by_sdk_deadline_cleans_an_observed_process() -> TestResult {
    let mut case = StartupCase::blocked()?;
    let settings = case
        .settings
        .clone()
        .startup_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(12)).unwrap());
    let mut pending = Box::pin(ManagedInstance::start(settings));
    let seen = tokio::select! {
        result = &mut pending => {
            println!("SDK deadline preparation observation: {}", serde_json::json!({
                "core_capture_created":case.state.join(".verysync-sidecar-core.log").try_exists()?,
                "identity_record_created":case.state.join(".verysync-sidecar-identity").try_exists()?,
                "private_key_created":case.state.join("key.pem").try_exists()?,
                "certificate_created":case.state.join("cert.pem").try_exists()?,
                "configuration_created":case.state.join("setting.dat").try_exists()?,
                "observed_serve_process":false,
                "startup_deadline_seconds":12,
            }));
            return Err(format!("startup ended before its observed deadline boundary: {result:?}").into());
        },
        pids = core_created(&case.binary, &case.state) => pids?,
    };
    let root = super::managed_pause::startup_root(&seen)?;
    let paused = super::managed_pause::PausedRoot::new(root)?;
    assert!(paused.is_paused()?);
    paused.leave_paused();
    let identity = private_identity(&case.state)?;
    let result = pending.await.map_err(verysync_sidecar::Error::from);
    assert!(
        matches!(result, Err(verysync_sidecar::Error::Timeout { .. })),
        "{result:?}"
    );
    wait_no_processes(&case.binary).await?;
    wait_state_available(&case.state).await?;
    case.unblock();
    let mut retried = start_checked(case.settings.clone()).await?;
    assert!(
        private_identity(&case.state)? == identity,
        "private identity mismatch"
    );
    assert!(inventory(&case.binary)
        .await?
        .contains(&retried.process_id()));
    retried
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    drop(retried);
    case.cleanup().await?;
    println!("public SDK startup deadline evidence: {{\"actual_core_observed\":true,\"actual_retained_root_frozen\":true,\"typed_sdk_timeout\":true,\"independent_process_exit_confirmed\":true,\"lease_released_separately\":true,\"explicit_retry_same_identity\":true}}");
    Ok(())
}

#[tokio::test]
async fn unwinding_a_ready_owner_cleans_the_exact_core_and_reuses_state() -> TestResult {
    let binary = source()?.path().to_owned();
    assert!(
        inventory(&binary).await?.is_empty(),
        "a previous case left an exact program alive"
    );
    let root = lifecycle_root()?;
    let state = root.path().join("state");
    let settings = options(source()?, &state)?;
    let owner = start_checked(settings.clone()).await?;
    let identity = owner.client().instance().device_id.clone();
    let files = private_identity(&state)?;
    assert!(inventory(&binary).await?.contains(&owner.process_id()));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _owner = owner;
        panic!("synthetic caller panic exercises ready managed-owner cleanup");
    }));
    assert!(result.is_err());
    wait_no_processes(&binary).await?;
    wait_state_available(&state).await?;
    assert!(
        private_identity(&state)? == files,
        "private identity mismatch"
    );
    let mut retried = start_checked(settings).await?;
    assert_eq!(retried.client().instance().device_id, identity);
    assert!(
        private_identity(&state)? == files,
        "private identity mismatch"
    );
    let exit = crate::lifecycle::shutdown(&mut retried).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    wait_no_processes(&binary).await?;
    println!("public ready-owner panic evidence: actual_core_observed=true unwind_caught=true exact_image_exit=true lease_released=true identity_files_retained=true explicit_retry_same_identity=true normal_retry_exit=true");
    Ok(())
}

#[tokio::test]
async fn cancelled_start_by_runtime_shutdown_keeps_cleanup_independent() -> TestResult {
    let mut case = StartupCase::blocked()?;
    let binary = case.binary.clone();
    let state = case.state.clone();
    let settings = case.settings.clone();
    let canary_root = lifecycle_root()?;
    let mut canary = start_checked(options(source()?, &canary_root.path().join("state"))?).await?;
    let canary_id = canary.client().instance().device_id.clone();
    let identity = tokio::task::spawn_blocking(move || -> TestResult<_> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let pending = runtime.spawn(ManagedInstance::start(settings));
        runtime.block_on(core_created(&binary, &state))?;
        assert!(!pending.is_finished());
        let identity = private_identity(&state)?;
        // No explicit abort or instance Drop: runtime shutdown drops its actual
        // pending startup task. The native owner thread must finish independently.
        drop(runtime);
        drop(pending);
        Ok(identity)
    })
    .await??;
    wait_no_processes(&case.binary).await?;
    wait_state_available(&case.state).await?;
    assert!(
        private_identity(&case.state)? == identity,
        "private identity mismatch"
    );
    assert_eq!(canary.client().system_status().await?.device_id, canary_id);
    case.unblock();
    let mut retried = start_checked(case.settings.clone()).await?;
    assert!(
        private_identity(&case.state)? == identity,
        "private identity mismatch"
    );
    assert!(inventory(&case.binary)
        .await?
        .contains(&retried.process_id()));
    retried
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    drop(retried);
    canary
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    drop(canary);
    case.cleanup().await?;
    println!("public runtime startup cancellation evidence: {{\"actual_core_observed\":true,\"pending_runtime_dropped\":true,\"native_cleanup_without_runtime\":true,\"other_instance_untouched\":true,\"identity_retained\":true,\"explicit_retry_ready\":true}}");
    Ok(())
}

#[tokio::test]
async fn cancelled_start_partial_identity_and_configuration_require_explicit_repair() -> TestResult
{
    let mut case = StartupCase::blocked()?;
    case.unblock();
    let mut first = start_checked(case.settings.clone()).await?;
    assert!(inventory(&case.binary).await?.contains(&first.process_id()));
    let identity = private_identity(&case.state)?;
    let sample = case.state.join("partial-state-sample.bin");
    std::fs::write(&sample, b"synthetic partial state must remain")?;
    let sample_sha = Sha256::digest(std::fs::read(&sample)?);
    first
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    drop(first);
    wait_no_processes(&case.binary).await?;
    let cert_path = case.state.join("cert.pem");
    let certificate = std::fs::read(&cert_path)?;
    let permissions = std::fs::metadata(&cert_path)?.permissions();
    std::fs::remove_file(&cert_path)?;
    let incomplete = ManagedInstance::start(case.settings.clone())
        .await
        .map_err(verysync_sidecar::Error::from);
    assert!(
        matches!(
            incomplete,
            Err(verysync_sidecar::Error::ManagedFailure { .. })
        ),
        "{incomplete:?}"
    );
    wait_no_processes(&case.binary).await?;
    assert!(!cert_path.exists());
    assert!(
        Sha256::digest(std::fs::read(case.state.join("key.pem"))?).as_slice() == identity.1,
        "private identity mismatch"
    );
    assert!(
        std::fs::read(case.state.join(".verysync-sidecar-identity"))? == identity.0,
        "private identity mismatch"
    );
    assert_eq!(Sha256::digest(std::fs::read(&sample)?), sample_sha);
    // The caller explicitly restores its own original certificate; startup must
    // not silently invent another identity to conceal the incomplete state.
    std::fs::write(&cert_path, certificate)?;
    std::fs::set_permissions(&cert_path, permissions)?;
    #[cfg(unix)]
    {
        let original = case.root.join("original-test-certificate");
        std::fs::rename(&cert_path, &original)?;
        let original_sha = Sha256::digest(std::fs::read(&original)?);
        std::os::unix::fs::symlink(&original, &cert_path)?;
        let aliased = ManagedInstance::start(case.settings.clone())
            .await
            .map_err(verysync_sidecar::Error::from);
        assert!(
            matches!(aliased, Err(verysync_sidecar::Error::LocalIo { .. })),
            "{aliased:?}"
        );
        wait_no_processes(&case.binary).await?;
        assert_eq!(Sha256::digest(std::fs::read(&original)?), original_sha);
        assert!(std::fs::symlink_metadata(&cert_path)?
            .file_type()
            .is_symlink());
        std::fs::remove_file(&cert_path)?;
        std::fs::rename(&original, &cert_path)?;
    }
    let config_path = case.state.join("setting.dat");
    let original_config = std::fs::read(&config_path)?;
    let saved = case.root.join("explicit-configuration-backup");
    std::fs::rename(&config_path, &saved)?;
    let missing_config = ManagedInstance::start(case.settings.clone())
        .await
        .map_err(verysync_sidecar::Error::from);
    assert!(
        matches!(
            missing_config,
            Err(verysync_sidecar::Error::ManagedFailure { .. })
        ),
        "{missing_config:?}"
    );
    wait_no_processes(&case.binary).await?;
    assert!(!config_path.exists());
    assert!(
        private_identity(&case.state)? == identity,
        "private identity mismatch"
    );
    assert!(
        std::fs::read(&saved)? == original_config,
        "private settings mismatch"
    );
    std::fs::rename(&saved, &config_path)?;
    #[cfg(unix)]
    {
        let original = case.root.join("original-test-configuration");
        std::fs::rename(&config_path, &original)?;
        assert!(Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&config_path)
            .status()?
            .success());
        let special = tokio::time::timeout(
            Duration::from_secs(5),
            ManagedInstance::start(case.settings.clone()),
        )
        .await?
        .map_err(verysync_sidecar::Error::from);
        assert!(
            matches!(special, Err(verysync_sidecar::Error::LocalIo { .. })),
            "{special:?}"
        );
        wait_no_processes(&case.binary).await?;
        assert!(
            std::fs::read(&original)? == original_config,
            "private settings mismatch"
        );
        std::fs::remove_file(&config_path)?;
        std::fs::rename(&original, &config_path)?;
    }
    let backup = case.root.join("explicit-identity-backup");
    std::fs::create_dir(&backup)?;
    let names = [
        "key.pem",
        "cert.pem",
        ".verysync-sidecar-identity",
        ".verysync-sidecar-configured",
    ];
    for name in names {
        std::fs::rename(case.state.join(name), backup.join(name))?;
    }
    let orphaned = ManagedInstance::start(case.settings.clone())
        .await
        .map_err(verysync_sidecar::Error::from);
    assert!(
        matches!(
            orphaned,
            Err(verysync_sidecar::Error::ManagedFailure { .. })
        ),
        "{orphaned:?}"
    );
    wait_no_processes(&case.binary).await?;
    assert!(
        std::fs::read(&config_path)? == original_config,
        "private settings mismatch"
    );
    for name in names {
        assert!(!case.state.join(name).exists());
        std::fs::rename(backup.join(name), case.state.join(name))?;
    }
    assert!(
        private_identity(&case.state)? == identity,
        "private identity mismatch"
    );
    std::fs::write(&config_path, b"synthetic invalid MessagePack configuration")?;
    let malformed = ManagedInstance::start(case.settings.clone())
        .await
        .map_err(verysync_sidecar::Error::from);
    assert!(
        matches!(
            &malformed,
            Err(error @ verysync_sidecar::Error::InvalidArtifact {
                kind: verysync_sidecar::operation::ArtifactKind::ManagedState,
                ..
            }) if error.stage() == verysync_sidecar::operation::ErrorStage::Verify
        ),
        "{malformed:?}"
    );
    wait_no_processes(&case.binary).await?;
    assert!(
        std::fs::read(&config_path)? == b"synthetic invalid MessagePack configuration",
        "malformed private settings mismatch"
    );
    assert!(
        private_identity(&case.state)? == identity,
        "private identity mismatch"
    );
    assert_eq!(Sha256::digest(std::fs::read(&sample)?), sample_sha);
    std::fs::write(&config_path, original_config)?;
    let mut restored = start_checked(case.settings.clone()).await?;
    assert!(
        private_identity(&case.state)? == identity,
        "private identity mismatch"
    );
    assert!(inventory(&case.binary)
        .await?
        .contains(&restored.process_id()));
    restored
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    drop(restored);
    case.cleanup().await?;
    #[cfg(unix)]
    println!("public private resource admission evidence: {{\"certificate_alias_rejected\":true,\"external_synthetic_target_unchanged\":true,\"link_preserved_for_explicit_repair\":true,\"fifo_configuration_rejected_without_blocking\":true}}");
    println!("public partial startup state evidence: {{\"missing_certificate_not_regenerated\":true,\"missing_configuration_not_regenerated\":true,\"orphan_configuration_not_reset\":true,\"missing_identity_not_regenerated_over_configuration\":true,\"private_key_identity_retained\":true,\"malformed_config_not_reset\":true,\"sample_sha_unchanged\":true,\"explicit_repair_same_identity_ready\":true,\"independent_process_cleanup\":true}}");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn cancelled_start_dangling_control_links_are_not_fresh_state() -> TestResult {
    for (index, name) in [
        "verysync.lock",
        "setting.dat",
        "key.pem",
        "cert.pem",
        ".verysync-sidecar-identity",
        ".verysync-sidecar-configured",
    ]
    .iter()
    .enumerate()
    {
        let mut case = StartupCase::blocked()?;
        case.unblock();
        // Public checksum rejection admits a new private state but executes no
        // helper or identity generation. This models an interrupted early start.
        let seed = ManagedOptions::new(
            LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(&case.binary)?)
                .expected_sha256([0; 32]),
            verysync_sidecar::LocalAbsolutePath::parse(&case.state).unwrap(),
            verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
                endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(
                    case.settings.management_endpoint().clone(),
                )
                .unwrap(),
                local_api: verysync_sidecar::managed::HttpLocalApiPolicy::Preserve,
            },
        )?;
        assert!(matches!(
            ManagedInstance::start(seed)
                .await
                .map_err(verysync_sidecar::Error::from),
            Err(verysync_sidecar::Error::InvalidArtifact { .. })
        ));
        wait_state_available(&case.state).await?;
        let sample = case.state.join("retained.bin");
        std::fs::write(&sample, b"synthetic cold-state sample")?;
        let target = case.root.join("must-not-be-created");
        let alias = case.state.join(name);
        std::os::unix::fs::symlink(&target, &alias)?;
        let result = ManagedInstance::start(case.settings.clone())
            .await
            .map_err(verysync_sidecar::Error::from);
        let kind = match result {
            Err(verysync_sidecar::Error::LocalIo { .. }) => "local_io",
            Err(_) => "other_error",
            Ok(mut instance) => {
                instance
                    .force_stop(
                        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
                    )
                    .await?;
                "accepted"
            }
        };
        wait_no_processes(&case.binary).await?;
        println!(
            "private cold-link control: name={name} result={kind} target_created={} key_created={}",
            target.exists(),
            case.state.join("key.pem").is_file()
        );
        assert_eq!(kind, "local_io");
        assert!(!target.exists());
        for resource in ["key.pem", "cert.pem", ".verysync-sidecar-identity"] {
            assert!(!case.state.join(resource).is_file());
        }
        assert!(std::fs::symlink_metadata(&alias)?.file_type().is_symlink());
        assert_eq!(std::fs::read(&sample)?, b"synthetic cold-state sample");
        std::fs::remove_file(&alias)?;
        if index == 0 {
            let mut repaired = start_checked(case.settings.clone()).await?;
            assert!(inventory(&case.binary)
                .await?
                .contains(&repaired.process_id()));
            assert_eq!(std::fs::read(&sample)?, b"synthetic cold-state sample");
            repaired
                .shutdown(verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
                ))
                .await
                .and_then(crate::lifecycle::confirmed_exit)?;
        }
        case.cleanup().await?;
    }
    println!("public dangling private resource evidence: {{\"six_control_aliases_exercised\":true,\"typed_rejection_before_generation\":true,\"external_synthetic_targets_not_created\":true,\"identity_not_regenerated\":true,\"sample_unchanged\":true,\"explicit_repair_ready\":true,\"independent_process_exit\":true}}");
    Ok(())
}
