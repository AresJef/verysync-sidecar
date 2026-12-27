use super::*;

pub(super) async fn owned_old(
    root: &Path,
    tcp: bool,
) -> TestResult<(ManagedInstance, ManagedOptions, PathBuf)> {
    owned_old_with_app_settings(root, tcp, false).await
}

pub(super) async fn owned_old_with_app_settings(
    root: &Path,
    tcp: bool,
    app_settings: bool,
) -> TestResult<(ManagedInstance, ManagedOptions, PathBuf)> {
    let source = upgrade_source()?;
    let program = root.join(
        source
            .path()
            .file_name()
            .ok_or("old executable basename missing")?,
    );
    std::fs::copy(source.path(), &program)?;
    let previous = hash(source.path())?;
    assert_eq!(hash(&program)?, previous);
    let base = options(&root.join("c"))?;
    let endpoint = if tcp {
        let port = crate::test_net::allocate_ephemeral_port_excluding_default()?;
        ManagementEndpoint::http(&format!("http://127.0.0.1:{port}/"))?
    } else {
        base.management_endpoint().clone()
    };
    let config = ManagedOptions::new(
        LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(&program)?)
            .expected_sha256(previous),
        verysync_sidecar::LocalAbsolutePath::parse(base.state_directory()).unwrap(),
        if endpoint.socket_path().is_some() {
            verysync_sidecar::managed::ManagedBindTarget::UnixSocket {
                local_api: verysync_sidecar::managed::UnixLocalApiPolicy::Preserve,
            }
        } else {
            verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
                endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(endpoint.clone())?,
                local_api: if app_settings {
                    verysync_sidecar::managed::HttpLocalApiPolicy::Disable
                } else {
                    verysync_sidecar::managed::HttpLocalApiPolicy::Preserve
                },
            }
        },
    )?
    .version_policy(VersionPolicy::AllowUnverified)
    .with_transient_read_retries();
    let core = ManagedInstance::start(config.clone()).await?;
    assert_eq!(core.program_info().version, "v2.33.1");
    Ok((core, config, program))
}

pub(super) fn hash(path: &Path) -> TestResult<[u8; 32]> {
    let mut hasher = Sha256::new();
    io::copy(&mut std::fs::File::open(path)?, &mut hasher)?;
    Ok(hasher.finalize().into())
}

pub(super) fn hex(hash: [u8; 32]) -> String {
    hash.into_iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn now() -> TestResult<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_nanos()
        .try_into()?)
}

pub(super) fn receipt_event(name: &str, stage: &str, detail: serde_json::Value) -> TestResult {
    println!(
        "{}-upgrade {}",
        if name.starts_with("s30-") {
            "s30"
        } else {
            "s29"
        },
        serde_json::json!({
            "case": name, "stage": stage, "unix_ns": now()?, "pid": std::process::id(),
            "detail": detail
        })
    );
    Ok(())
}

pub(super) fn pinned_program() -> TestResult<PathBuf> {
    let value =
        PathBuf::from(std::env::var_os("VERYSYNC_TEST_BINARY").ok_or("fixed engine missing")?);
    let actual = hex(hash(&value)?);
    assert_eq!(actual, std::env::var("VERYSYNC_TEST_BINARY_SHA256")?);
    Ok(value)
}

pub(super) fn original_receipt(name: &str, receipt: &UpgradeReceipt, error: &Error) -> TestResult {
    use std::error::Error as _;
    assert_eq!(receipt.outcome(), UpgradeOutcome::Unknown);
    receipt_event(
        name,
        "original-receipt",
        serde_json::json!({
            "receipt": receipt,
            "top": format!("{error}"), "origin": error.source().map(ToString::to_string),
        }),
    )
}

// The fixture brackets real calls with a separate process that reads native
// accounting. No environment switch affects the candidate SDK operation.
pub(super) async fn process_observer_barrier(case: &str, phase: &str) -> TestResult {
    let Some(root) = std::env::var_os("VERYSYNC_S29_PHASE_DIR").map(PathBuf::from) else {
        return Ok(());
    };
    tokio::time::timeout(Duration::from_secs(12), async {
        while !root.join("attached").is_file() {
            if root.join("unavailable").is_file() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let stem = root.join(format!("{case}-{phase}"));
        std::fs::File::create_new(stem.with_extension("request"))?;
        while !stem.with_extension("response").is_file() {
            if root.join("unavailable").is_file() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;
    Ok(())
}

pub(super) async fn await_process_observer() -> TestResult {
    let Some(root) = std::env::var_os("VERYSYNC_S29_PHASE_DIR").map(PathBuf::from) else {
        return Ok(());
    };
    tokio::time::timeout(Duration::from_secs(12), async {
        while !root.join("attached").is_file() && !root.join("unavailable").is_file() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    Ok(())
}

// The fixture must observe its original process without launching an inventory
// command inside the independently monitored SDK window.
#[cfg(unix)]
pub(super) struct FixtureExit(libc::pid_t);

#[cfg(unix)]
impl FixtureExit {
    pub(super) fn open(pid: u32) -> io::Result<Self> {
        let pid = libc::pid_t::try_from(pid)
            .ok()
            .filter(|pid| *pid > 0)
            .ok_or_else(|| io::Error::other("invalid private process ID"))?;
        Ok(Self(pid))
    }

    #[allow(unsafe_code)] // Read-only observation of the fixture's native PID.
    pub(super) fn exited(&self) -> io::Result<bool> {
        // SAFETY: Signal zero only observes the task-owned process. A recycled
        // PID can delay confirmation, and no signal is sent.
        if unsafe { libc::kill(self.0, 0) } == 0 {
            return Ok(false);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::ESRCH) => Ok(true),
            _ => Err(error),
        }
    }
}

#[cfg(windows)]
pub(super) struct FixtureExit(std::os::windows::io::OwnedHandle);

#[cfg(windows)]
impl FixtureExit {
    #[allow(unsafe_code)] // Read-only synchronization with the fixture's native PID.
    pub(super) fn open(pid: u32) -> io::Result<Self> {
        use std::os::windows::io::{FromRawHandle, OwnedHandle};
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE};
        // SAFETY: The fixture owns this PID and requests read-only synchronization.
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: A successful call returns one newly owned non-inheritable handle.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }

    #[allow(unsafe_code)] // Read-only observation of the retained process.
    pub(super) fn exited(&self) -> io::Result<bool> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        // SAFETY: The handle remains open for this zero-time wait.
        match unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

// Libtest's listing mode runs no tests and creates no engine state. It gives
// the external observer a real short-lived child on both sides of the window.
pub(super) fn calibrate_process_creation(name: &str, stage: &str) -> TestResult {
    let mut child = std::process::Command::new(std::env::current_exe()?)
        .arg("--list")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    let id = child.id();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait()? {
            assert!(status.success(), "libtest list mode failed");
            return receipt_event(name, stage, serde_json::json!({"pid": id}));
        }
        if std::time::Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err("the isolated calibration child exceeded its deadline".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub(super) async fn verify_comparison(
    name: &str,
    core: &ManagedInstance,
    receipt: &UpgradeReceipt,
    program: &Path,
    expected: UpgradeProgramMatch,
    digest: [u8; 32],
    requests: &AtomicUsize,
) -> TestResult {
    let data = program.with_file_name("retained-s29.txt");
    let configuration = core.state_directory().join("setting.dat");
    let before = (hash(&data)?, hash(&configuration)?);
    assert_eq!(hash(program)?, digest);
    assert_eq!(receipt.outcome(), UpgradeOutcome::Unknown);
    let seen = requests.load(Ordering::SeqCst);
    process_observer_barrier(name, "before-control").await?;
    calibrate_process_creation(name, "calibration-child")?;
    process_observer_barrier(name, "begin").await?;
    receipt_event(
        name,
        "begin-recovery",
        serde_json::json!({
            "operation_id": receipt.operation_id(), "requests_seen": seen
        }),
    )?;
    let result = core
        .observe_upgrade_program(
            receipt,
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(8)).unwrap(),
        )
        .await?;
    receipt_event(
        name,
        "end-recovery",
        serde_json::json!({
            "operation_id": result.operation_id,
            "comparison": format!("{:?}", result.comparison),
            "original_outcome": format!("{:?}", result.original_outcome),
            "sdk_sha256": result.current_sha256.map(hex), "true_sha256": hex(digest),
            "requests_seen": requests.load(Ordering::SeqCst)
        }),
    )?;
    process_observer_barrier(name, "end").await?;
    calibrate_process_creation(name, "calibration-after")?;
    process_observer_barrier(name, "after-control").await?;
    assert_eq!(result.comparison, expected, "{:?}", result.source);
    assert_eq!(result.original_outcome, UpgradeOutcome::Unknown);
    assert_eq!(result.operation_id, receipt.operation_id());
    assert_eq!(result.current_sha256, Some(digest));
    assert_eq!(hash(program)?, digest);
    assert_eq!((hash(&data)?, hash(&configuration)?), before);
    assert_eq!(requests.load(Ordering::SeqCst), seen);
    Ok(())
}
