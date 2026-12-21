//! One private owner thread holds native process containment and the state lease.

use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{
    atomic::{AtomicBool, AtomicU8, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};

use tokio::sync::{oneshot, watch};

use super::{
    bootstrap, io_error, log_health, process::OwnedProcess, ManagedLogHealth, ManagedOptions,
};
use crate::{
    ApiKey, Client, ConnectOptions, DeviceId, Error, OperationDispatch, ProcessDiagnostic,
    ProgramInfo, Result,
};

/// Startup failed before authenticated readiness. Inspect the legacy SDK error
/// and the separate evidence about creation of the owned core.
#[derive(Debug)]
pub struct ManagedStartError {
    dispatch: OperationDispatch,
    source: Error,
}

impl ManagedStartError {
    /// What the SDK established about creating the owned core. A possible
    /// dispatch includes a native start attempt whose outcome was not observed.
    pub fn dispatch(&self) -> OperationDispatch {
        self.dispatch
    }

    /// The same error returned by [ManagedInstance::start].
    pub fn cause(&self) -> &Error {
        &self.source
    }
}

impl fmt::Display for ManagedStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.dispatch {
            OperationDispatch::Dispatched => f.write_str(
                "The owned core started, but authenticated readiness failed. Check the private instance before starting it again. ",
            )?,
            OperationDispatch::PossiblyDispatched => f.write_str(
                "The owned core may have started. Check the private instance before starting it again. ",
            )?,
            _ => {}
        }
        fmt::Display::fmt(&self.source, f)
    }
}

impl From<ManagedStartError> for Error {
    fn from(error: ManagedStartError) -> Self {
        error.source
    }
}
impl std::error::Error for ManagedStartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

#[derive(Default)]
struct StartupTracking {
    committed: AtomicBool,
    process: AtomicU8,
}

impl StartupTracking {
    const PREPARING: u8 = 0;
    const STARTING: u8 = 1;
    const STARTED: u8 = 2;
    const CLOSED: u8 = 3;

    fn take_dispatch_on_error(&self) -> OperationDispatch {
        match self.process.compare_exchange(
            Self::PREPARING,
            Self::CLOSED,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) | Err(Self::CLOSED) => OperationDispatch::NotDispatched,
            Err(Self::STARTED) => OperationDispatch::Dispatched,
            Err(_) => OperationDispatch::PossiblyDispatched,
        }
    }
}

/// Observed exit of this managed program and its native containment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedExit {
    /// Actual normal exit code, absent when terminated by a Unix signal.
    pub code: Option<i32>,
    /// Actual Unix termination signal; absent on Windows or a normal exit.
    pub signal: Option<i32>,
    /// Whether owner cancellation/drop requested forced cleanup.
    pub forced: bool,
    /// Whether the private process group or Job has no live members.
    pub tree_stopped: bool,
    /// Whether the owned upstream state lock was observed available after tree
    /// exit. The separate library lease is released before publishing this report.
    pub state_released: bool,
    /// Bounded private output, excluded from ordinary Debug text.
    pub diagnostic: ProcessDiagnostic,
}

/// A library-owned local program, distinct from a borrowed management `Client`.
///
/// Explicit startup checks the executable and private state, then authenticates
/// the selected endpoint and verifies its persisted identity before returning.
/// The private owner thread retains the state lease through process cleanup.
/// The default lifetime requests exact contained-process cleanup on owner drop.
/// Explicit Persistent lifetime retains a successfully started core instead; a
/// cloned Client never takes ownership. Await `wait_for_exit` for actual termination.
/// No process, service, logger or parent signal handler is installed implicitly.
pub struct ManagedInstance {
    pub(super) options: ManagedOptions,
    client: Client,
    info: ProgramInfo,
    state: PathBuf,
    pid: u32,
    _owner: Sender<()>,
    exit: watch::Receiver<Option<ManagedExit>>,
    log_health: Option<Arc<Mutex<ManagedLogHealth>>>,
    pub(super) shutdown_admission: Arc<super::ShutdownAdmission>,
    pub(super) state_ready_for_backup: bool,
    pub(super) generation: super::state::Generation,
    pub(super) pending_startup: Arc<Mutex<Option<bootstrap::PendingStartAttempt>>>,
    pub(super) cli_program: Arc<Mutex<Option<bootstrap::CliProgram>>>,
}

struct ReadyContext {
    log_health: Option<Arc<Mutex<ManagedLogHealth>>>,
    generation: super::state::Generation,
    info: ProgramInfo,
    key: ApiKey,
    identity: DeviceId,
    state: PathBuf,
    pid: u32,
}

impl ManagedInstance {
    pub(super) fn exit_snapshot(&self) -> Option<ManagedExit> {
        self.exit.borrow().as_ref().cloned()
    }

    pub(super) fn request_force_cleanup(&self) -> Result<()> {
        self._owner.send(()).map_err(|_| Error::ManagedFailure {
            reason: "owned control thread is no longer available",
        })
    }

    /// Start the selected program using private state and explicit version policy.
    /// The default accepts only the fixed validated baseline.
    ///
    /// Requires a caller-owned Tokio runtime with I/O and timers. Preparation,
    /// filesystem operations and blocking process reaping run on one private
    /// thread. A dropped/failed startup closes its ownership channel so that
    /// thread cleans up only its exact processes. Partial private state remains
    /// available for diagnosis/retry; it is never cleared to conceal a failure.
    /// Cleanup continues independently of the Tokio runtime, but dropping this
    /// future does not synchronously wait for process exit. An immediate explicit
    /// retry can return [`Error::ManagedStateInUse`] while cleanup owns the lease.
    /// Dropping a Tokio task's JoinHandle alone does not cancel that task.
    /// On failure, normal ownership cleanup still applies. The error does not
    /// establish that the old process has exited or its state lease was released.
    pub async fn start(options: ManagedOptions) -> std::result::Result<Self, ManagedStartError> {
        let tracking = Arc::new(StartupTracking::default());
        Self::start_tracked(options, None, None, tracking.clone())
            .await
            .map_err(|source| ManagedStartError {
                dispatch: tracking.take_dispatch_on_error(),
                source,
            })
    }

    pub(super) async fn start_bound(
        options: ManagedOptions,
        origin: Option<bootstrap::RestartOrigin>,
        workflow_deadline: Option<Instant>,
    ) -> Result<Self> {
        Self::start_tracked(options, origin, workflow_deadline, Arc::default()).await
    }

    async fn start_tracked(
        options: ManagedOptions,
        origin: Option<bootstrap::RestartOrigin>,
        workflow_deadline: Option<Instant>,
        tracking: Arc<StartupTracking>,
    ) -> Result<Self> {
        tokio::runtime::Handle::try_current().map_err(|_| Error::InvalidConfiguration {
            reason: "managed startup requires a Tokio runtime with I/O and timers",
        })?;
        let deadline =
            Instant::now()
                .checked_add(options.timeout)
                .ok_or(Error::InvalidConfiguration {
                    reason: "managed startup deadline is not representable",
                })?;
        let deadline = workflow_deadline.map_or(deadline, |workflow| deadline.min(workflow));
        let (owner, cancel) = mpsc::channel();
        let (ready_sender, ready) = oneshot::channel();
        let (exit_sender, exit) = watch::channel(None);
        let worker_options = options.clone();
        let worker_tracking = tracking.clone();
        let shutdown_admission = Arc::new(super::ShutdownAdmission::default());
        let worker_admission = Arc::clone(&shutdown_admission);
        std::thread::Builder::new()
            .name("verysync-sidecar-owner".to_owned())
            .spawn(move || {
                owner_thread(
                    (worker_options, origin),
                    cancel,
                    ready_sender,
                    exit_sender,
                    deadline,
                    worker_tracking,
                    worker_admission,
                )
            })
            .map_err(|e| io_error("create private owner thread", e))?;
        let startup = async {
            let context = ready.await.map_err(|_| Error::ManagedFailure {
                reason: "owner ended before startup metadata",
            })??;
            let client = loop {
                if let Some(report) = exit.borrow().as_ref().cloned() {
                    return Err(Error::ManagedProcessExited {
                        operation: "reach authenticated managed readiness",
                        code: report.code,
                        diagnostic: Some(report.diagnostic),
                    });
                }
                let connection = ConnectOptions::new(options.endpoint.clone(), context.key.clone())
                    .transport(options.transport.clone())
                    .expected_device_id(context.identity.clone())
                    .version_policy(options.version_policy)
                    .request_timeout(options.request_timeout)?;
                match Client::connect(connection).await {
                    Ok(client) => break client,
                    Err(Error::Transport { .. } | Error::Timeout { .. }) => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    Err(error) => return Err(error),
                }
            };
            if let Some(report) = exit.borrow().as_ref().cloned() {
                return Err(Error::ManagedProcessExited {
                    operation: "reach authenticated managed readiness",
                    code: report.code,
                    diagnostic: Some(report.diagnostic),
                });
            }
            if client.instance().version.version != context.info.version {
                return Err(Error::ProgramRejected {
                    reason: "management version differs from the selected program's CLI version",
                });
            }
            let client = if options.transient_read_retries {
                client.with_transient_read_retries()
            } else {
                client
            };
            tracking.committed.store(true, Ordering::Release);
            Ok(Self {
                options,
                client,
                info: context.info,
                state: context.state,
                pid: context.pid,
                _owner: owner,
                exit,
                shutdown_admission,
                log_health: context.log_health,
                state_ready_for_backup: true,
                generation: context.generation,
                pending_startup: Arc::default(),
                cli_program: Arc::default(),
            })
        };
        tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), startup)
            .await
            .map_err(|_| Error::Timeout {
                operation: "start managed instance",
            })?
    }
    /// Apply one preference change and adopt a verified replacement connection
    /// after GUI reload. The write workflow owns the mutation lock.
    pub async fn change_preferences(
        &mut self,
        change: crate::PreferenceChange<'_>,
        options: crate::OperationOptions,
    ) -> Result<crate::PreferenceReport> {
        let report = self
            .client
            .admin()
            .change_preferences(change, options)
            .await?;
        if let Some(fresh) = &report.client {
            self.client = fresh.clone();
        }
        Ok(report)
    }

    /// Borrow management access; cloning the Client never takes ownership.
    pub fn client(&self) -> &Client {
        &self.client
    }
    /// Select a native GUI authentication mode once and adopt the API-key
    /// connection after GUI reload. Actual LDAP login is verified separately.
    pub async fn set_gui_auth_mode(
        &mut self,
        mode: &crate::GuiAuthMode,
        timeout: Duration,
    ) -> Result<crate::GuiAuthModeUpdate> {
        let update = self.client.admin().set_gui_auth_mode(mode, timeout).await?;
        self.client = update.client.clone();
        Ok(update)
    }

    /// Set local GUI credentials once and adopt the authenticated API-key
    /// connection after native GUI reload. No core restart or force is used.
    /// A separate GUI login verifies the supplied password.
    pub async fn set_local_gui_credentials(
        &mut self,
        credentials: &crate::GuiCredentials,
        timeout: Duration,
    ) -> Result<crate::GuiCredentialUpdate> {
        let update = self
            .client
            .admin()
            .set_local_gui_credentials(credentials, timeout)
            .await?;
        self.client = update.client.clone();
        Ok(update)
    }

    /// Rotate the management key once and adopt the freshly authenticated
    /// connection for subsequent owned lifecycle operations. The root process
    /// is not restarted. Old borrowed clients retain their previous credential.
    /// Check the returned readback/refusal flags. After cancellation or unknown
    /// outcome, explicitly reconnect with the retained proposed key.
    pub async fn rotate_api_key(
        &mut self,
        key: ApiKey,
        timeout: Duration,
    ) -> Result<crate::ApiKeyRotation> {
        let rotation = self.client.admin().rotate_api_key(key, timeout).await?;
        self.client = rotation.client.clone();
        Ok(rotation)
    }

    /// Read-only credential recovery for this same owned identity. A failed
    /// authentication leaves the owner and its original connection intact.
    /// Performs no key change, restart or process termination.
    pub async fn reconnect_with_api_key(&mut self, key: ApiKey) -> Result<()> {
        let client = self.client.admin().reconnect_with_api_key(key).await?;
        self.client = client;
        Ok(())
    }

    /// Explicitly authenticate and adopt a new direct local management endpoint
    /// for this same owned identity. Preserve process ownership and the shared
    /// mutation lock; no configuration write, restart or process action follows.
    /// Successful adoption also selects the endpoint/trust for future owned
    /// starts. Active connection request limits come from the supplied options;
    /// configured managed-start deadlines keep their independent selections.
    /// Failure leaves the old client and startup selections intact.
    pub async fn reconnect_management(&mut self, options: ConnectOptions) -> Result<()> {
        if self.exit_snapshot().is_some() {
            return Err(Error::ManagedFailure {
                reason: "cannot adopt a management connection after owned exit",
            });
        }
        if options
            .expected_device_id
            .as_ref()
            .is_some_and(|id| id != &self.client.instance().device_id)
        {
            return Err(Error::InvalidConfiguration {
                reason: "replacement management options conflict with the owned identity",
            });
        }
        let state = if options.endpoint.socket_path()
            == Some(self.options.state.join("gui.sock").as_path())
        {
            self.options.state.clone()
        } else {
            self.state.clone()
        };
        // Reuse the same local ownership address constraints before connecting;
        // remote/prefixed endpoints cannot become a managed startup selection.
        let selected = ManagedOptions::new(
            self.options.program.clone(),
            state,
            options.endpoint.clone(),
        )?;
        let endpoint = options.endpoint.clone();
        let transport = options.transport.clone();
        let client = self
            .client
            .connect_management_replacement(
                options.expected_device_id(self.client.instance().device_id.clone()),
            )
            .await?;
        if self.exit_snapshot().is_some() {
            return Err(Error::ManagedFailure {
                reason: "owned instance exited during management reconnection",
            });
        }
        if client.instance().version.version != self.info.version {
            return Err(Error::ProgramRejected {
                reason: "replacement management version differs from the owned program",
            });
        }
        self.options.state = selected.state;
        self.options.endpoint = endpoint;
        self.options.transport = transport;
        self.client = client;
        Ok(())
    }

    /// Read the latest bounded log health for this caller-owned generation.
    /// Persistent instances return `None`. The capture text and native path remain private.
    pub fn log_health(&self) -> Option<ManagedLogHealth> {
        self.log_health.as_ref().map(|health| {
            *health
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        })
    }

    /// Inspect the executable identity checked at startup.
    pub fn program_info(&self) -> &ProgramInfo {
        &self.info
    }

    /// The program selected for the next startup. After a failed program switch
    /// this can differ from `program_info`, which describes the last ready core.
    pub fn selected_program(&self) -> &crate::LocalProgram {
        &self.options.program
    }

    /// Borrow the canonical native private state directory.
    pub fn state_directory(&self) -> &Path {
        &self.state
    }

    /// Return the retained root child's PID as diagnostic data, not a kill token.
    pub fn process_id(&self) -> u32 {
        self.pid
    }

    /// Wait for actual process-tree exit and release of the private state lease.
    ///
    /// This does not send a shutdown request. Place a caller-selected timeout
    /// around this future if needed; cancelling the wait does not stop the owner.
    pub async fn wait_for_exit(&mut self) -> Result<ManagedExit> {
        self.observe_exit().await
    }

    pub(super) async fn observe_exit(&self) -> Result<ManagedExit> {
        let mut exit = self.exit.clone();
        loop {
            if let Some(report) = exit.borrow().as_ref().cloned() {
                if !report.tree_stopped || !report.state_released {
                    return Err(Error::ManagedFailure {
                        reason: "owned process-tree or state cleanup could not be confirmed",
                    });
                }
                return Ok(report);
            }
            exit.changed().await.map_err(|_| Error::ManagedFailure {
                reason: "owner ended without an exit report",
            })?;
        }
    }
}

impl fmt::Debug for ManagedInstance {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ManagedInstance")
            .field("program", &self.info)
            .field("root_pid", &self.pid)
            .finish_non_exhaustive()
    }
}

fn owner_thread(
    startup: (ManagedOptions, Option<bootstrap::RestartOrigin>),
    cancel: Receiver<()>,
    ready: oneshot::Sender<Result<ReadyContext>>,
    exit: watch::Sender<Option<ManagedExit>>,
    deadline: Instant,
    tracking: Arc<StartupTracking>,
    shutdown_admission: Arc<super::ShutdownAdmission>,
) {
    let (options, origin) = startup;
    let mut prepared = match bootstrap::prepare_bound(&options, &cancel, deadline, origin.as_ref())
    {
        Ok(prepared) => prepared,
        Err(error) => {
            let _ = ready.send(Err(error));
            return;
        }
    };
    let state = prepared.lease.path().to_owned();
    if let Err(error) = bootstrap::check_active(&cancel, deadline) {
        let _ = ready.send(Err(error));
        return;
    }
    if tracking
        .process
        .compare_exchange(
            StartupTracking::PREPARING,
            StartupTracking::STARTING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }
    if let Some(origin) = &origin {
        if let Err(error) = origin.mark_spawning() {
            let _ = ready.send(Err(error));
            return;
        }
    }
    let spawned = spawn_core(
        &prepared.binary,
        &state,
        &mut prepared.lease,
        options.lifetime,
        options.upgrade_checks,
        prepared.outbound_proxy.as_deref(),
    );
    let (mut process, mut capture) = match spawned {
        Ok(pair) => pair,
        Err(error) => {
            // No child was returned. Never certify a normal exit.
            let _ = prepared
                .lease
                .record_stop(prepared.generation, prepared.info.sha256, false);
            drop(prepared.lease);
            let _ = ready.send(Err(error));
            return;
        }
    };
    tracking
        .process
        .store(StartupTracking::STARTED, Ordering::Release);
    let generation = prepared.generation;
    let program_digest = prepared.info.sha256;
    let log_health = (options.lifetime != super::ManagedLifetime::Persistent)
        .then(|| Arc::new(Mutex::new(ManagedLogHealth::default())));
    let context = ReadyContext {
        log_health: log_health.clone(),
        generation,
        info: prepared.info,
        key: prepared.key,
        identity: prepared.identity,
        state,
        pid: process.id(),
    };
    let lease = prepared.lease;
    // Even if the receiver has gone away, reap and verify the tree below.
    let _ = ready.send(Ok(context));
    let mut forced = false;
    let status = loop {
        log_health::check_capture(&mut capture, log_health.as_deref());
        match process.try_wait() {
            Ok(Some(status)) => break Some(status),
            Err(_) => {
                forced = true;
                let _ = process.abort();
                break process.try_wait().ok().flatten();
            }
            Ok(None) => {}
        }
        match cancel.recv_timeout(Duration::from_millis(10)) {
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected)
                if options.lifetime == super::ManagedLifetime::Persistent
                    && tracking.committed.load(Ordering::Acquire) =>
            {
                // Keep the exact child/lease on this existing owner thread.
                // Abrupt caller exit releases OS handles without a service.
                std::thread::sleep(Duration::from_millis(100));
            }
            _ => {
                forced = true;
                let _ = process.abort();
                break process.try_wait().ok().flatten();
            }
        }
    };
    shutdown_admission.retire();
    // Process status and upstream resource release are separate observations.
    // Both checks share the caller budget, with a five-second cleanup floor.
    let cleanup_started = Instant::now();
    let mut deadline = shutdown_admission.cleanup_deadline(cleanup_started);
    let (tree_stopped, state_released) = loop {
        let tree_stopped =
            process.finish_before(deadline).is_ok() && process.tree_stopped().unwrap_or(false);
        let state_released = tree_stopped && lease.confirm_engine_released(deadline).is_ok();
        if state_released || Instant::now() < deadline {
            break (tree_stopped, state_released);
        }
        // A later force_stop can extend the budget while a check is blocked.
        let extended = shutdown_admission.cleanup_deadline(cleanup_started);
        if extended <= deadline {
            break (tree_stopped, state_released);
        }
        deadline = extended;
    };
    let _ = capture.seek(SeekFrom::Start(0));
    let mut diagnostic = Vec::new();
    let _ = Read::by_ref(&mut capture)
        .take(65536)
        .read_to_end(&mut diagnostic);
    let report = ManagedExit {
        code: status.as_ref().and_then(ExitStatus::code),
        signal: exit_signal(status.as_ref()),
        forced,
        tree_stopped,
        state_released,
        diagnostic: ProcessDiagnostic::new(diagnostic),
    };
    drop(process);
    shutdown_admission.wait_for_dispatch();
    if state_released {
        // A failed write leaves the prior pending record or an invalid body.
        // Readers cannot certify either as a stopped generation.
        let _ = lease.record_stop(
            generation,
            program_digest,
            tracking.committed.load(Ordering::Acquire) && !forced && report.code == Some(0),
        );
    }
    drop(lease);
    // Publish only after releasing the diagnostic handle as well. On Windows
    // this private handle denies rename/delete while it remains open.
    drop(capture);
    let _ = exit.send(Some(report));
}

fn spawn_core(
    binary: &Path,
    state: &Path,
    lease: &mut super::state::StateLease,
    lifetime: super::ManagedLifetime,
    upgrade_checks: super::ManagedUpgradeChecks,
    outbound_proxy: Option<&str>,
) -> Result<(OwnedProcess, File)> {
    let mut capture = super::native::open_private(&state.join(".verysync-sidecar-core.log"), false)
        .map_err(|e| io_error("open private core diagnostics", e))?;
    capture
        .set_len(0)
        .map_err(|e| io_error("reset private core diagnostics", e))?;
    capture
        .seek(SeekFrom::Start(0))
        .map_err(|e| io_error("position private core diagnostics", e))?;
    let mut command = bootstrap::command(binary, state);
    command
        .arg("serve")
        .arg("--home")
        .arg(state)
        .args(["--no-browser", "--no-restart"]);
    if upgrade_checks == super::ManagedUpgradeChecks::Disabled {
        command.arg("--no-upgrade");
    } else {
        command.env_remove("STNOUPGRADE");
    }
    if let Some(proxy) = outbound_proxy {
        command
            .env("ALL_PROXY", proxy)
            .env("ALL_PROXY_NO_FALLBACK", "1");
    }
    lease.release_engine_lock_for_spawn();
    let retained = lifetime == super::ManagedLifetime::CallerOwned;
    let io = super::process::ProcessIo {
        stdin_pipe: false,
        stdout: if retained {
            Some(
                capture
                    .try_clone()
                    .map_err(|e| io_error("capture core output", e))?,
            )
        } else {
            None
        },
        stderr: if retained {
            Some(
                capture
                    .try_clone()
                    .map_err(|e| io_error("capture core errors", e))?,
            )
        } else {
            None
        },
    };
    Ok((
        OwnedProcess::spawn(command, false, lifetime, io)
            .map_err(|e| io_error("spawn owned program", e))?,
        capture,
    ))
}

fn exit_signal(status: Option<&ExitStatus>) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.and_then(ExitStatusExt::signal)
    }
    #[cfg(not(unix))]
    {
        let _ = status;
        None
    }
}

#[cfg(all(test, feature = "engine-tests"))]
#[path = "instance_regressions.rs"]
mod instance_regressions;

#[cfg(test)]
mod retry_tests;
