//! Start, monitor and stop a dedicated VerySync process.
//!
//! Choose a verified [`LocalProgram`], a private state
//! directory and a [`ManagedBindTarget`]. Build [`ManagedOptions`] and call
//! [`ManagedInstance::start`] on your Tokio runtime. Keep the returned owner
//! to confirm process exit and state release before changing files.
//!
//! Use [`ManagedOptions::connect_existing`] for access to persistent state
//! without taking ownership. For an independently managed instance, start
//! with [`Client::connect`](crate::Client::connect).
//!
//! Read [lifetime choices](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/managed-instances.md)
//! and [upgrade recovery](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/program-upgrades.md).
//! To obtain a program first, see [program preparation](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/program-preparation.md)
//! with the optional `download` feature.

pub(crate) mod upgrade_receipt;
pub(crate) mod upgrades;

// Task-local request attribution does not follow work onto blocking threads.
// Install the public entry before constructing any errors, including secondary
// failures. The scoped closure is synchronous and never needs an executor.
pub(crate) fn blocking_work<T>(
    entry: &'static crate::ErrorLocation,
    work: impl FnOnce() -> crate::Result<T>,
) -> impl FnOnce() -> crate::Result<T> {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};
    let scoped = crate::error::request_scope(entry, async move { work() });
    move || match std::pin::pin!(scoped).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => Err(crate::Error::TaskFailed {
            source: None,
            context: crate::ErrorContext::new(entry, crate::ErrorStage::Persist),
        }),
    }
}

mod appconf;
#[cfg(feature = "download")]
mod archive;
mod backup;
mod bootstrap;
mod command;
mod control_generation;
pub use control_generation::{ManagedControlGeneration, ManagedGenerationStatus};
mod observation;
pub use observation::{ManagedExitObservation, ManagedExitObservationOutcome};
mod host;
pub use host::{
    NativeWatchLimitExit, NativeWatchLimitObservation, NativeWatchLimitOutcome, WatchLimitMinimum,
};
mod completions;
pub use completions::{NativeCompletionAction, NativeCompletionExit, NativeCompletionOutcome};
mod database;
mod paths;
pub use backup::{
    apply_state_copy_cleanup, inspect_state_copies, preview_state_copy_cleanup, StateBackup,
    StateBackupInfo, StateBackupOptions, StateCopyCleanupPlan, StateCopyCleanupResult,
    StateCopyEntry, StateCopyInventory, StateCopyKind, StateCopyPolicy, StateCopyRecoveryWitness,
};
pub use database::{
    DatabaseCommand, DatabaseCommandExit, DatabaseCommandOutcome, DatabaseCountRow,
};
pub use paths::{
    HttpLocalApiPolicy, LoopbackEndpoint, ManagedBindTarget, NativeStoragePaths,
    NativeStoragePathsExit, NativeStoragePathsOutcome, UnixLocalApiPolicy,
};
#[cfg(feature = "download")]
mod cache;
#[cfg(feature = "download")]
mod download;
#[cfg(feature = "download")]
pub use cache::{
    CacheAutoCleanup, CacheGeneration, CacheGenerationRole, CacheInventory, CachePolicy,
    CacheProgramReference, CachePruneOptions, CachePruneReport, CacheQuota, CacheStatus,
    CachedProgram, ProgramCache,
};
#[cfg(feature = "download")]
pub use download::{DownloadOptions, LocalArchiveOptions, PreparedProgram};
mod instance;
pub use instance::{ManagedExit, ManagedInstance, ManagedStartError};
mod log_health;
pub use log_health::{ManagedLogError, ManagedLogHealth};
mod browser;
mod launcher;
pub(crate) mod native;
mod process;
pub use browser::{NativeBrowserExit, NativeBrowserOutcome};
mod restart;
pub use restart::{ManagedRestartReport, ProgramTransition};
mod shutdown;
pub use shutdown::ManagedLifecycleEffect;
pub use shutdown::ManagedShutdownReport;
pub(crate) use shutdown::{ShutdownAdmission, ShutdownRequestTracking};
mod state;
pub(crate) mod transfer_staging;
pub use transfer_staging::checkpoint::{CheckpointIssue, DownloadCheckpoint};
pub use transfer_staging::{
    discard_download_checkpoint, inspect_download_staging, reclaim_abandoned_download_staging,
    reclaim_download_staging, DownloadStagingCleanupOptions, DownloadStagingEntry,
    DownloadStagingId, DownloadStagingInspectOptions, DownloadStagingReclaim, DownloadStagingState,
    InventoryLimit, StagingInventory,
};
pub(crate) use transfer_staging::{DownloadStaging, StagingSetupFailure};
mod upgrade;
mod upgrade_installation;
mod upgrade_observation;
pub use upgrade::{KernelUpgradeCommand, KernelUpgradeExit};
pub use upgrade_installation::{
    KernelInstallationEffect, KernelInstallationOutcome, KernelInstallationReport,
    KernelReadinessOutcome, KernelReadinessReport,
};
pub(crate) use upgrade_observation::UpgradeObservationScope;
pub use upgrade_observation::{
    observe_current_upgrade_program, UpgradeProgramMatch, UpgradeProgramObservation,
    UpgradeProgramUncertainty,
};

const PROGRAM_CACHE_MARKER: &str = ".verysync-sidecar-cache-v1";

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::{Error, LocalProgram, ManagementEndpoint, Result, VersionPolicy};

/// Availability of the kernel's explicit release-check endpoint.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ManagedUpgradeChecks {
    /// Keep the official `--no-upgrade` startup flag (the default). Explicit
    /// upload/trigger handlers retain their own separately observed behavior.
    #[default]
    Disabled,
    /// Enable manual checks and force the periodic upgrade interval to zero
    /// before serving. Selecting this value performs no check or download.
    Manual,
}

/// Lifetime selected before creating an owned core; never a system service.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ManagedLifetime {
    /// Dropping the owner or exiting the caller ends its private core.
    #[default]
    CallerOwned,
    /// Explicitly keep a successfully started core after owner/caller exit.
    /// External OS job/cgroup/console termination policies still apply.
    Persistent,
}

/// Settings for explicitly starting a caller-selected local program.
///
/// The state must be new/empty or already marked as owned by this library. The
/// library refuses an ordinary existing application state. Its exclusive state
/// lease is separate from any engine lock. Addresses are explicit: a socket must
/// be `gui.sock` directly inside the state, or HTTP(S) must use a literal loopback
/// IP, a fixed port and no proxy prefix. No address discovery occurs.
#[derive(Clone)]
pub struct ManagedOptions {
    pub(crate) program: LocalProgram,
    pub(crate) state: PathBuf,
    pub(crate) endpoint: ManagementEndpoint,
    pub(crate) timeout: Duration,
    pub(crate) request_timeout: Duration,
    pub(crate) lifetime: ManagedLifetime,
    pub(crate) version_policy: VersionPolicy,
    pub(crate) upgrade_checks: ManagedUpgradeChecks,
    pub(crate) transient_read_retries: bool,
    pub(crate) transport: crate::ManagementTransport,
    pub(crate) local_api_enabled: Option<bool>,
}
crate::internal::redact::private_debug!(ManagedOptions);

impl ManagedOptions {
    /// Choose the local program, dedicated persistent state and management address.
    ///
    /// # Errors
    ///
    /// Returns `UnsupportedTransport` here for an HTTPS bind without `tls` or a
    /// Unix socket on an unsupported platform. No process has started.
    /// Returns `InvalidInput` if the state path or bind target is invalid. Returns
    /// `LimitExceeded` when input exceeds its size budget.
    pub fn new(
        program: LocalProgram,
        state: crate::LocalAbsolutePath,
        target: ManagedBindTarget,
    ) -> Result<Self> {
        let state = state.into_path_buf();
        let local_api_enabled = target.local_api_enabled();
        let endpoint = match target {
            ManagedBindTarget::UnixSocket { .. } => {
                crate::LocalAbsolutePath::new(state.join("gui.sock"))
                    .and_then(ManagementEndpoint::unix_socket)
                    .map_err(|error| {
                        crate::core::validation_at(
                            error,
                            crate::error::context!("ManagedOptions::new", Validate, Some("state")),
                        )
                    })?
            }
            ManagedBindTarget::LoopbackHttp { endpoint, .. } => endpoint.endpoint().clone(),
        };
        if let Some(_socket) = endpoint.socket_path() {
            #[cfg(unix)]
            if _socket.as_os_str().as_encoded_bytes().len() >= 104 {
                return Err(Error::LimitExceeded {
                    resource: crate::LimitResource::PathBytes,
                    limit: 103,
                    context: crate::error::context!("ManagedOptions::new", Validate, Some("state")),
                });
            }
            #[cfg(not(unix))]
            return Err(Error::UnsupportedTransport {
                kind: crate::UnsupportedTransportKind::UnixSocketOnPlatform,
                context: crate::error::context!("ManagedOptions::new", Validate),
            });
        }
        #[cfg(not(feature = "tls"))]
        if endpoint
            .http_url()
            .is_some_and(|url| url.scheme() == "https")
        {
            return Err(Error::UnsupportedTransport {
                kind: crate::UnsupportedTransportKind::TlsFeatureDisabled,
                context: crate::error::context!("ManagedOptions::new", Validate),
            });
        }
        // The fixed program's configuration protocol uses UTF-8 strings. Native
        // operations keep PathBuf; conversion fails rather than replacing bytes.
        state.to_str().ok_or(Error::InvalidInput {
            reason: "path encoding is not representable",
            issue: crate::InputIssue::Encoding,
            context: crate::error::context!("ManagedOptions::new", Validate, Some("state")),
        })?;
        if let Some(path) = endpoint.socket_path() {
            path.to_str().ok_or(Error::InvalidInput {
                reason: "path encoding is not representable",
                issue: crate::InputIssue::Encoding,
                context: crate::error::context!("ManagedOptions::new", Validate, Some("state")),
            })?;
        }
        Ok(Self {
            program,
            state,
            endpoint,
            timeout: Duration::from_secs(30),
            request_timeout: Duration::from_secs(10),
            lifetime: ManagedLifetime::CallerOwned,
            version_policy: VersionPolicy::ValidatedOnly,
            upgrade_checks: ManagedUpgradeChecks::Disabled,
            transient_read_retries: false,
            transport: crate::ManagementTransport::default(),
            local_api_enabled,
        })
    }

    /// Set the total managed startup deadline, including preparation and readiness.
    pub fn startup_timeout(mut self, timeout: crate::NonZeroTimeout) -> Self {
        self.timeout = timeout.as_duration();
        self
    }

    /// Explicitly permit an unverified version, for example a selected older
    /// upgrade source. The default accepts only the fixed baseline. The known
    /// configuration-schema checks still apply; this grants no compatibility
    /// or support claim for other versions. CLI and management versions must
    /// match, and no newer executable is selected or downloaded automatically.
    pub fn version_policy(mut self, policy: VersionPolicy) -> Self {
        self.version_policy = policy;
        self
    }

    /// Select explicit release-check availability. Manual mode keeps periodic
    /// upgrades disabled, including for reused state. An in-place upgrade can
    /// replace its executable; use a dedicated mutable copy for such requests.
    pub fn upgrade_checks(mut self, checks: ManagedUpgradeChecks) -> Self {
        self.upgrade_checks = checks;
        self
    }

    /// Enable bounded transient reads for eligible high-level operations.
    /// Legacy requests retain their single-attempt behavior.
    pub fn with_transient_read_retries(mut self) -> Self {
        self.transient_read_retries = true;
        self
    }

    /// Set the retained management Client's per-request deadline (default 10s).
    /// The total startup deadline remains independently enforced.
    pub fn management_request_timeout(mut self, timeout: crate::NonZeroTimeout) -> Self {
        self.request_timeout = timeout.as_duration();
        self
    }

    /// Select per-connection management trust and an explicit proxy. This does
    /// not install server certificates. Managed HTTPS requires matching native
    /// certificate/key material and normal client trust/hostname validation.
    pub fn management_transport(mut self, transport: crate::ManagementTransport) -> Self {
        self.transport = transport;
        self
    }

    /// Explicitly select core persistence before startup (default CallerOwned).
    /// Helpers and cancelled/failed startup still request exact cleanup. An
    /// abrupt caller death after persistent core creation can leave that core
    /// running before authenticated startup returns. No service is installed.
    pub fn lifetime(mut self, lifetime: ManagedLifetime) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// Inspect the explicitly selected core lifetime policy.
    pub fn lifetime_policy(&self) -> ManagedLifetime {
        self.lifetime
    }

    /// Reconnect read-only to an existing completed private state/endpoint.
    ///
    /// Reads protected persisted identity/credentials, then authenticates that
    /// identity. Does not acquire process ownership, run/check the selected
    /// executable, create state, change configuration, or stop an existing core.
    ///
    /// # Errors
    ///
    /// Returns `Authentication` for rejected credentials, `IdentityMismatch` for a different
    /// device or a transport error if the handshake fails.
    pub async fn connect_existing(&self) -> Result<crate::Client> {
        crate::error::at_entry!("ManagedOptions::connect_existing", async move {
            crate::error::require_runtime(crate::error::context!(
                "ManagedOptions::connect_existing",
                Preflight
            ))?;
            let options = self.clone();
            let (key, identity) = tokio::task::spawn_blocking(blocking_work(
                &const { crate::ErrorLocation::new("ManagedOptions::connect_existing", None) },
                move || bootstrap::existing_connection(&options),
            ))
            .await
            .map_err(|source| Error::TaskFailed {
                source: Some(crate::OpaqueError::new(
                    source,
                    crate::ErrorCategory::LocalSystem,
                )),
                context: crate::error::context!("ManagedOptions::connect_existing", Dispatch),
            })??;
            crate::Client::connect(
                crate::ConnectOptions::new(self.endpoint.clone(), key)
                    .transport(self.transport.clone())
                    .expected_device_id(identity)
                    .version_policy(self.version_policy)
                    .request_timeout(crate::NonZeroTimeout::new(self.request_timeout)?),
            )
            .await
        })
        .await
    }

    /// Borrow the explicit dedicated state path.
    pub fn state_directory(&self) -> &Path {
        &self.state
    }

    /// Borrow the selected local program without executing or inspecting it.
    pub fn program(&self) -> &LocalProgram {
        &self.program
    }

    /// Borrow the selected management address.
    pub fn management_endpoint(&self) -> &ManagementEndpoint {
        &self.endpoint
    }
}

fn io_error(operation: &'static str, source: std::io::Error) -> Error {
    Error::local_io(
        operation,
        source,
        crate::error::context!("ManagedInstance::start", Persist),
    )
}

pub use crate::engine_source::EngineSource;
pub use crate::engine_source::ProgramInfo;
pub use crate::error::ManagedStateLock;
pub use crate::error::ProcessDiagnostic;
pub use crate::upgrade_receipt::UpgradeAction;
pub use crate::upgrade_receipt::UpgradeCheckpoint;
pub use crate::upgrade_receipt::UpgradeCheckpointStage;
pub use crate::upgrade_receipt::UpgradeDispatch;
pub use crate::upgrade_receipt::UpgradeOperationResult;
pub use crate::upgrade_receipt::UpgradeOutcome;
pub use crate::upgrade_receipt::UpgradeReceipt;
pub use crate::upgrade_receipt::UpgradeRequestEvidence;
pub use crate::upgrades::FailedUpgradeRead;
pub use crate::upgrades::KernelUpgradeCheck;
pub use crate::upgrades::UpgradeQueryReport;

crate::internal::redact::private_debug!(UpgradesClient<'_>);

/// Query or change the running engine through [`Client::upgrades`](crate::Client::upgrades).
/// This handle borrows the connection and shares its write lock with client clones.
#[derive(Clone, Copy)]
pub struct UpgradesClient<'a>(pub(crate) &'a crate::Client);

#[cfg(test)]
pub(crate) fn assert_digest_redacted(value: &impl std::fmt::Debug) {
    for text in [format!("{value:?}"), format!("{value:#?}")] {
        assert!(!text.contains("171"));
        assert!(!text.to_ascii_lowercase().contains(&"ab".repeat(32)));
    }
}
