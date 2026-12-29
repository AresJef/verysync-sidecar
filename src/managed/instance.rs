//! One private owner thread holds native process containment and the state lease.

use std::fmt;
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
    cause: Error,
}

impl ManagedStartError {
    /// What the SDK established about creating the owned core. A possible
    /// dispatch includes a native start attempt whose outcome was not observed.
    pub fn dispatch(&self) -> OperationDispatch {
        self.dispatch
    }

    /// The same error returned by [ManagedInstance::start].
    pub fn cause(&self) -> &Error {
        &self.cause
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
        fmt::Display::fmt(&self.cause, f)
    }
}

impl From<ManagedStartError> for Error {
    fn from(error: ManagedStartError) -> Self {
        error.cause
    }
}
impl std::error::Error for ManagedStartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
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
#[derive(Clone, Debug)]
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
    /// Failure encountered while retaining the private output.
    pub diagnostic_error: Option<Arc<Error>>,
}

impl PartialEq for ManagedExit {
    fn eq(&self, other: &Self) -> bool {
        let failure = |exit: &ManagedExit| {
            exit.diagnostic_error.as_ref().map(|error| {
                (
                    error.category(),
                    error.io_error().map(|io| (io.kind(), io.raw_os_error())),
                )
            })
        };
        self.code == other.code
            && self.signal == other.signal
            && self.forced == other.forced
            && self.tree_stopped == other.tree_stopped
            && self.state_released == other.state_released
            && self.diagnostic == other.diagnostic
            && failure(self) == failure(other)
    }
}
impl Eq for ManagedExit {}

impl ManagedExit {
    fn startup_failure(self) -> Error {
        // The exit watch retains its own Arc. Reconstruct only the audited OS
        // leaf when the published diagnostic is still shared.
        let secondary = self
            .diagnostic_error
            .map(|error| match Arc::try_unwrap(error) {
                Ok(error) => error,
                Err(error) => match error.io_error() {
                    Some(io) => io_error(
                        "retain private core diagnostics",
                        io.raw_os_error()
                            .map_or_else(|| io.kind().into(), std::io::Error::from_raw_os_error),
                    ),
                    None => Error::TaskFailed {
                        source: None,
                        context: crate::error::context!("ManagedInstance::start", Observe),
                    },
                },
            });
        Error::ManagedProcessExited {
            operation: "reach authenticated managed readiness",
            code: self.code,
            diagnostic: Some(self.diagnostic),
            context: crate::error::context!("ManagedInstance::start", Dispatch),
        }
        .secondary(secondary)
    }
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

fn owned_argument(error: Error, location: &'static crate::ErrorLocation) -> Error {
    if error.stage() == crate::ErrorStage::Validate
        && error.location().parameter() == location.parameter()
    {
        crate::core::validation_at(
            error,
            crate::ErrorContext::new(location, crate::ErrorStage::Validate),
        )
    } else {
        error
    }
}

impl ManagedInstance {
    pub(super) fn exit_snapshot(&self) -> Option<ManagedExit> {
        self.exit.borrow().as_ref().cloned()
    }

    pub(super) fn request_force_cleanup(&self) -> Result<()> {
        self._owner.send(()).map_err(|_| Error::ManagedFailure {
            reason: "owned control thread is no longer available",
            context: crate::error::context!("ManagedStartError::cause", Dispatch),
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
    ///
    /// # Errors
    ///
    /// Returns `ManagedStartError` if state acquisition, launch or readiness fails. Inspect its
    /// dispatch evidence and cause before another start.
    pub async fn start(options: ManagedOptions) -> std::result::Result<Self, ManagedStartError> {
        crate::error::at_entry!("ManagedInstance::start", async move {
            let tracking = Arc::new(StartupTracking::default());
            Self::start_tracked(options, None, None, tracking.clone())
                .await
                .map_err(|source| ManagedStartError {
                    dispatch: tracking.take_dispatch_on_error(),
                    cause: source,
                })
        })
        .await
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
        crate::error::require_runtime(crate::error::context!("ManagedInstance::start", Preflight))?;
        let deadline = Instant::now()
            .checked_add(options.timeout)
            .ok_or(Error::InvalidInput {
                reason: "managed startup deadline is not representable",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!(
                    "ManagedInstance::start",
                    Validate,
                    Some("options")
                ),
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
            .spawn(super::blocking_work(
                &const { crate::ErrorLocation::new("ManagedInstance::start", None) },
                move || {
                    owner_thread(
                        (worker_options, origin),
                        cancel,
                        ready_sender,
                        exit_sender,
                        deadline,
                        worker_tracking,
                        worker_admission,
                    );
                    Ok(())
                },
            ))
            .map_err(|e| io_error("create private owner thread", e))?;
        let startup = async {
            let context = ready.await.map_err(|_| Error::ManagedFailure {
                reason: "owner ended before startup metadata",
                context: crate::error::context!("ManagedInstance::start", Dispatch),
            })??;
            let client = loop {
                if let Some(report) = exit.borrow().as_ref().cloned() {
                    return Err(report.startup_failure());
                }
                let connection = ConnectOptions::new(options.endpoint.clone(), context.key.clone())
                    .transport(options.transport.clone())
                    .expected_device_id(context.identity.clone())
                    .version_policy(options.version_policy)
                    .request_timeout(crate::NonZeroTimeout::new(options.request_timeout)?);
                match Client::connect(connection).await {
                    Ok(client) => break client,
                    Err(Error::Transport { .. } | Error::Timeout { .. }) => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    Err(error) => return Err(error),
                }
            };
            if let Some(report) = exit.borrow().as_ref().cloned() {
                return Err(report.startup_failure());
            }
            if client.instance().version.version != context.info.version {
                return Err(Error::InvalidArtifact {
                    reason: "management version differs from the selected program's CLI version",
                    source: None,
                    kind: crate::ArtifactKind::Executable,
                    context: crate::error::context!("ManagedInstance::start", Verify),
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
                source: None,
                context: crate::error::context!("ManagedInstance::start", Receive),
            })?
    }
    /// Apply one preference change and adopt a verified replacement connection
    /// after GUI reload. The write workflow owns the mutation lock.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if operation setup fails validation. Inspect `Ok(report)` for the
    /// original result and subsequent evidence. An unconfirmed outcome does not establish
    /// success.
    pub async fn change_preferences(
        &mut self,
        change: crate::PreferenceChange<'_>,
        options: crate::OperationOptions,
    ) -> Result<crate::PreferenceReport> {
        crate::error::at_entry!("ManagedInstance::change_preferences", async move {
            let report = self
                .client
                .admin()
                .change_preferences(change, options)
                .await
                .map_err(|error| {
                    owned_argument(
                        error,
                        &const {
                            crate::ErrorLocation::new(
                                "ManagedInstance::change_preferences",
                                Some("change"),
                            )
                        },
                    )
                })?;
            if let Some(fresh) = &report.client {
                self.client = fresh.clone();
            }
            Ok(report)
        })
        .await
    }

    /// Borrow management access to the current instance. Cloning the client shares
    /// its connection and write lock. Keep the owner to observe process exit.
    pub fn client(&self) -> &Client {
        &self.client
    }
    /// Select a native GUI authentication mode once and adopt the API-key
    /// connection after GUI reload. Actual LDAP login is verified separately.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if communication fails. If dispatch leaves the effect
    /// uncertain, inspect `MutationOutcomeUnknown` and read back the affected state before
    /// another write.
    pub async fn set_gui_auth_mode(
        &mut self,
        mode: &crate::GuiAuthMode,
        timeout: crate::NonZeroTimeout,
    ) -> Result<crate::GuiAuthModeUpdate> {
        crate::error::at_entry!("ManagedInstance::set_gui_auth_mode", async move {
            let update = self
                .client
                .admin()
                .set_gui_auth_mode(mode, timeout)
                .await
                .map_err(|error| {
                    owned_argument(
                        error,
                        &const {
                            crate::ErrorLocation::new(
                                "ManagedInstance::set_gui_auth_mode",
                                Some("mode"),
                            )
                        },
                    )
                })?;
            self.client = update.client.clone();
            Ok(update)
        })
        .await
    }

    /// Set local GUI credentials once and adopt the authenticated API-key
    /// connection after native GUI reload. No core restart or force is used.
    /// A separate GUI login verifies the supplied password.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if communication fails. If dispatch leaves the effect
    /// uncertain, inspect `MutationOutcomeUnknown` and read back the affected state before
    /// another write.
    pub async fn set_local_gui_credentials(
        &mut self,
        credentials: &crate::GuiCredentials,
        timeout: crate::NonZeroTimeout,
    ) -> Result<crate::GuiCredentialUpdate> {
        crate::error::at_entry!("ManagedInstance::set_local_gui_credentials", async move {
            let update = self
                .client
                .admin()
                .set_local_gui_credentials(credentials, timeout)
                .await
                .map_err(|error| {
                    owned_argument(
                        error,
                        &const {
                            crate::ErrorLocation::new(
                                "ManagedInstance::set_local_gui_credentials",
                                Some("credentials"),
                            )
                        },
                    )
                })?;
            self.client = update.client.clone();
            Ok(update)
        })
        .await
    }

    /// Rotate the management key once and adopt the freshly authenticated
    /// connection for subsequent owned lifecycle operations. The root process
    /// is not restarted. Old borrowed clients retain their previous credential.
    /// Check the returned readback/refusal flags. After cancellation or unknown
    /// outcome, explicitly reconnect with the retained proposed key.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if communication fails. If dispatch leaves the effect
    /// uncertain, inspect `MutationOutcomeUnknown` and read back the affected state before
    /// another write.
    pub async fn rotate_api_key(
        &mut self,
        key: crate::admin::ReplacementApiKey,
        timeout: crate::NonZeroTimeout,
    ) -> Result<crate::ApiKeyRotation> {
        crate::error::at_entry!("ManagedInstance::rotate_api_key", async move {
            let rotation = self
                .client
                .admin()
                .rotate_management_api_key(key, timeout)
                .await
                .map_err(|error| {
                    owned_argument(
                        error,
                        &const {
                            crate::ErrorLocation::new(
                                "ManagedInstance::rotate_api_key",
                                Some("key"),
                            )
                        },
                    )
                })?;
            self.client = rotation.client.clone();
            Ok(rotation)
        })
        .await
    }

    /// Read-only credential recovery for this same owned identity. A failed
    /// authentication leaves the owner and its original connection intact.
    /// Performs no key change, restart or process termination.
    ///
    /// # Errors
    ///
    /// Returns `Authentication` for rejected credentials, `IdentityMismatch` for a different
    /// device or a transport error if the handshake fails.
    pub async fn reconnect_with_api_key(&mut self, key: ApiKey) -> Result<()> {
        crate::error::at_entry!("ManagedInstance::reconnect_with_api_key", async move {
            let client = self.client.admin().reconnect_with_api_key(key).await?;
            self.client = client;
            Ok(())
        })
        .await
    }

    /// Explicitly authenticate and adopt a new direct local management endpoint
    /// for this same owned identity. Preserve process ownership and the shared
    /// mutation lock; no configuration write, restart or process action follows.
    /// Successful adoption also selects the endpoint/trust for future owned
    /// starts. Active connection request limits come from the supplied options;
    /// configured managed-start deadlines keep their independent selections.
    /// Failure leaves the old client and startup selections intact.
    ///
    /// # Errors
    ///
    /// Returns `Authentication` for rejected credentials, `IdentityMismatch` for a different
    /// device or a transport error if the handshake fails.
    pub async fn reconnect_management(&mut self, options: ConnectOptions) -> Result<()> {
        crate::error::at_entry!("ManagedInstance::reconnect_management", async move {
            if self.exit_snapshot().is_some() {
                return Err(Error::ManagedFailure {
                    reason: "cannot adopt a management connection after owned exit",
                    context: crate::error::context!(
                        "ManagedInstance::reconnect_management",
                        Dispatch
                    ),
                });
            }
            if options
                .expected_device_id
                .as_ref()
                .is_some_and(|id| id != &self.client.instance().device_id)
            {
                return Err(Error::InvalidInput {
                    reason: "replacement management options conflict with the owned identity",
                    issue: crate::InputIssue::Format,
                    context: crate::error::context!(
                        "ManagedInstance::reconnect_management",
                        Validate,
                        Some("options")
                    ),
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
                crate::LocalAbsolutePath::new(state)?,
                if options.endpoint.socket_path().is_some() {
                    super::ManagedBindTarget::UnixSocket {
                        local_api: super::UnixLocalApiPolicy::Preserve,
                    }
                } else {
                    super::ManagedBindTarget::LoopbackHttp {
                        endpoint: super::LoopbackEndpoint::new(options.endpoint.clone()).map_err(
                            |error| {
                                crate::core::validation_at(
                                    error,
                                    crate::error::context!(
                                        "ManagedInstance::reconnect_management",
                                        Validate,
                                        Some("options")
                                    ),
                                )
                            },
                        )?,
                        local_api: super::HttpLocalApiPolicy::Preserve,
                    }
                },
            )?;
            if selected.endpoint.socket_path() != options.endpoint.socket_path() {
                return Err(Error::invalid_input(
                    "managed socket must be gui.sock in the owned state",
                    crate::error::context!(
                        "ManagedInstance::reconnect_management",
                        Validate,
                        Some("options")
                    ),
                ));
            }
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
                    context: crate::error::context!(
                        "ManagedInstance::reconnect_management",
                        Dispatch
                    ),
                });
            }
            if client.instance().version.version != self.info.version {
                return Err(Error::InvalidArtifact {
                    reason: "replacement management version differs from the owned program",
                    source: None,
                    kind: crate::ArtifactKind::Executable,
                    context: crate::error::context!(
                        "ManagedInstance::reconnect_management",
                        Verify
                    ),
                });
            }
            self.options.state = selected.state;
            self.options.endpoint = endpoint;
            self.options.transport = transport;
            self.client = client;
            Ok(())
        })
        .await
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
    ///
    /// # Errors
    ///
    /// Returns a managed process error if the owned child cannot be observed. A nonzero exit is
    /// evidence to inspect in the returned status.
    pub async fn wait_for_exit(&mut self) -> Result<ManagedExit> {
        self.observe_exit().await
    }

    pub(super) async fn observe_exit(&self) -> Result<ManagedExit> {
        let mut exit = self.exit.clone();
        loop {
            if let Some(report) = exit.borrow().as_ref().cloned() {
                if !report.tree_stopped || !report.state_released {
                    if let Some(error) = self.shutdown_admission.cleanup_error() {
                        return Err(error);
                    }
                    return Err(Error::ManagedFailure {
                        reason: "owned process-tree or state cleanup could not be confirmed",
                        context: crate::error::context!("ManagedInstance::wait_for_exit", Dispatch),
                    });
                }
                return Ok(report);
            }
            exit.changed().await.map_err(|_| Error::ManagedFailure {
                reason: "owner ended without an exit report",
                context: crate::error::context!("ManagedInstance::wait_for_exit", Dispatch),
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
    #[cfg(unix)]
    let slot = if options.lifetime == super::ManagedLifetime::Persistent {
        match super::process::reaper::SHARED.reserve() {
            Ok(slot) => Some(slot),
            Err(error) => {
                let _ = ready.send(Err(error));
                return;
            }
        }
    } else {
        None
    };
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
    let log_health = capture.as_ref().map(log_health::Capture::health);
    let context = ReadyContext {
        log_health,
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
        let received = capture.as_mut().is_some_and(log_health::Capture::drain);
        match process.try_wait() {
            Ok(Some(status)) => break Some(status),
            Err(_) => {
                forced = true;
                let _ = process.abort();
                break process.try_wait().ok().flatten();
            }
            Ok(None) => {}
        }
        match cancel.recv_timeout(if received {
            Duration::ZERO
        } else {
            Duration::from_millis(10)
        }) {
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected)
                if options.lifetime == super::ManagedLifetime::Persistent
                    && tracking.committed.load(Ordering::Acquire) =>
            {
                shutdown_admission.retire();
                shutdown_admission.wait_for_dispatch();
                drop(lease);
                process.detach(
                    #[cfg(unix)]
                    slot.expect("persistent startup reserved a reaper slot"),
                );
                return;
            }
            _ => {
                forced = true;
                let _ = process.abort();
                break process.try_wait().ok().flatten();
            }
        }
    };
    shutdown_admission.retire();
    let (diagnostic, diagnostic_error) = match capture {
        Some(capture) => {
            let health = capture.health();
            let bytes = capture.finish();
            let health = *health.lock().unwrap_or_else(|e| e.into_inner());
            let error = health.last_failure.map(|failure| {
                let source = failure
                    .native_code
                    .map_or_else(|| failure.kind.into(), std::io::Error::from_raw_os_error);
                Arc::new(io_error("retain private core diagnostics", source))
            });
            (health.diagnostic(&bytes), error)
        }
        None => (
            ProcessDiagnostic::tail(&[], 0, None, crate::PayloadState::Unavailable),
            None,
        ),
    };
    // Process status and upstream resource release are separate observations.
    // Both checks share the caller budget, with a five-second cleanup floor.
    let cleanup_started = Instant::now();
    let mut deadline = shutdown_admission.cleanup_deadline(cleanup_started);
    let (tree_stopped, state_released) = loop {
        let tree_stopped = match process
            .finish_before(deadline)
            .and_then(|()| process.tree_stopped())
        {
            Ok(stopped) => stopped,
            Err(source) => {
                // The containment poll synthesizes TimedOut when the budget expires.
                if source.kind() != std::io::ErrorKind::TimedOut || source.raw_os_error().is_some()
                {
                    shutdown_admission.record_cleanup_failure(io_error(
                        "confirm owned process tree exit",
                        source,
                    ));
                }
                false
            }
        };
        let state_released = tree_stopped
            && match lease.confirm_engine_released(deadline) {
                Ok(()) => true,
                Err(error) => {
                    shutdown_admission.record_cleanup_failure(error);
                    false
                }
            };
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
    let report = ManagedExit {
        code: status.as_ref().and_then(ExitStatus::code),
        signal: exit_signal(status.as_ref()),
        forced,
        tree_stopped,
        state_released,
        diagnostic,
        diagnostic_error,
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
    let _ = exit.send(Some(report));
}

fn spawn_core(
    binary: &Path,
    state: &Path,
    lease: &mut super::state::StateLease,
    lifetime: super::ManagedLifetime,
    upgrade_checks: super::ManagedUpgradeChecks,
    outbound_proxy: Option<&str>,
) -> Result<(OwnedProcess, Option<log_health::Capture>)> {
    let (capture, io) = match lifetime {
        super::ManagedLifetime::CallerOwned => {
            let (capture, io) = log_health::Capture::open(state)
                .map_err(|e| io_error("open private core diagnostics", e))?;
            (Some(capture), io)
        }
        super::ManagedLifetime::Persistent => (
            None,
            super::process::ProcessIo {
                stdin_pipe: false,
                stdout: None,
                stderr: None,
            },
        ),
    };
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
    match OwnedProcess::spawn(command, false, lifetime, io) {
        Ok(process) => Ok((process, capture)),
        Err(error) => {
            if let Some(capture) = capture {
                capture.finish();
            }
            Err(io_error("spawn owned program", error))
        }
    }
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

#[test]
fn early_exit_preserves_shared_diagnostic_failure() {
    use std::error::Error as _;
    let exit = ManagedExit {
        code: Some(1),
        signal: None,
        forced: false,
        tree_stopped: true,
        state_released: true,
        diagnostic: ProcessDiagnostic::new(b"private output".to_vec()),
        diagnostic_error: Some(Arc::new(io_error(
            "read private output",
            std::io::Error::from_raw_os_error(2),
        ))),
    };
    let failure = ManagedStartError {
        cause: exit.clone().startup_failure(),
        dispatch: OperationDispatch::Dispatched,
    };
    assert!(std::ptr::eq(
        failure.cause(),
        failure.source().unwrap().downcast_ref::<Error>().unwrap()
    ));
    assert!(!format!("{failure:?}").contains("private output"));
    let cause = Error::from(failure);
    assert_eq!(
        cause.process_diagnostic().unwrap().body_bytes(),
        b"private output"
    );
    assert_eq!(
        cause
            .secondary_error()
            .unwrap()
            .io_error()
            .unwrap()
            .raw_os_error(),
        Some(2)
    );
}
