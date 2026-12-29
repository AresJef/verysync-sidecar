#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! Manage an official VerySync instance from Rust.
//!
//! Use [`Client::connect`] on your Tokio runtime to check a running device and
//! read [`Client::system_status`]. Supply the expected device ID independently.
//! Dropping the client leaves the process running. Use [`ManagedInstance::start`]
//! when your application owns a dedicated process and private state.
//!
//! ## Try an endpoint offline
//!
//! Run this example with just the crate dependency. It parses an address
//! without opening a connection or starting VerySync.
//!
//! ```rust
//! use verysync_sidecar::ManagementEndpoint;
//!
//! fn main() -> verysync_sidecar::Result<()> {
//!     let endpoint = ManagementEndpoint::http("https://synthetic.invalid/control")?;
//!     if let Some(address) = endpoint.http_address() {
//!         println!("{address}");
//!     }
//!     Ok(())
//! }
//! ```
//!
//! This prints `https://synthetic.invalid/control`. The endpoint preserves the
//! reverse proxy prefix exactly. It adds no trailing slash to `/control`.
//!
//! Follow the [first connection guide](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/first-success.md)
//! for a read against an isolated instance.
//!
//! ## Production risks in VerySync v2.33.2
//!
//! - **Upgrades.** The tested official upgrade feed used plaintext HTTP and offered no Windows ARM64 package. Verify the artifact and digest independently.
//! - **Windows directories.** A move with merge or recursive delete can return HTTP 500 after changing children. Inspect both source and destination before trying again.
//! - **Local Sync over SFTP.** The engine does not verify host keys. Avoid this backend when you need to authenticate the server.
//! - **LDAP.** Strict StartTLS fails before login. Keep certificate checks enabled and avoid plaintext fallback.
//! - **Settings.** HTTP 200 can leave a change unapplied. Read the stored fields and check the running service separately.
//! - **Outbound traffic.** Background CDN and telemetry connections can leave the host. Enforce network restrictions at the host firewall.
//!
//! ## Choose features
//!
//! - **Default `tls`** enables HTTPS with certificate and hostname verification.
//!   Without it, [`ManagementEndpoint::http`] still parses an HTTPS URL.
//!   [`ConnectOptions::new`] and [`local_api::LocalApiConnectOptions::new`] accept
//!   that endpoint. Connecting then returns [`Error::UnsupportedTransport`].
//!   For HTTPS, [`ManagedOptions::new`] and [`ManagementProxy::new`] return that
//!   error during construction. [`ManagementTransport::trusted_certificates_pem`]
//!   and [`ManagementTransport::trusted_certificate_der`] also reject valid trust material at construction.
//! - **Optional `download`** enables `tls` and the 15 program preparation and
//!   cache types, including `DownloadOptions` and `ProgramCache`.
//!   [Preparing a program](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/program-preparation.md)
//!   requires an explicit call. Starting it is a separate decision.
//! - **File transfers** work without `download`. Use
//!   [`files::FilesClient::download_file_and_verify`] for one call. To resume
//!   across processes, call [`files::FilesClient::prepare_resumable_download`],
//!   save the [`DownloadCheckpoint`] privately and pass the reopened checkpoint
//!   to [`files::FilesClient::download_from_checkpoint`].
//!
//! ## Find a call by object
//!
//! | What you have | Where to start |
//! | --- | --- |
//! | A program or private state directory | [`releases`] for pins and targets, [`managed`] for process ownership |
//! | A folder ID or peer | [`folders`] for registration and sharing, [`devices`] for peer settings |
//! | A path or transfer | [`files`] for bytes and history, [`sync`] for scans, events and Local Sync |
//! | A listener or account | [`network`] for connections and relays, [`admin`] for preferences and credentials |
//! | A separate Local-API endpoint or custom request | [`local_api`] for its protocol, [`raw`] for explicit request effects |
//! | A support question or uncertain result | [`capabilities`] for validation scope, [`operation`] for reports and recovery |
//!
//! [Find an operation](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/sdk-operations.md),
//! [handle a failure](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/error-handling.md)
//! or migrate from [0.1 to 0.2](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/migration-0.1-to-0.2.md)
//! and [0.2 to 0.3](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/migration-0.2-to-0.3.md).

// Linux MIPS uses the reverse of the generic Linux stream/datagram values.
// An incorrect libc architecture selection otherwise becomes a runtime
// EPROTOTYPE during management connection establishment.
#[cfg(all(target_os = "linux", target_env = "gnu", target_arch = "mips64"))]
const _: () = assert!(libc::SOCK_STREAM == 2 && libc::SOCK_DGRAM == 1);

pub mod admin;
mod client;
mod core;
pub mod devices;
mod error;
pub mod files;
pub mod folders;
mod internal;
pub mod managed;
pub mod network;
pub mod releases;
pub mod sync;

use admin::{
    auxiliary, configuration, diagnostics_preferences, gui_listener, gui_preferences, gui_session,
    hardware, ldap, licenses, maintenance, management_auth, official_account, preferences,
    system_preferences,
};
use core::{
    auth, control_observation, control_operation, endpoint, engine_source, management_transport,
    operation_diagnostics, operation_options, operation_summary, operations, path, status,
};
use devices::device_options;
use files::{directory_creation, file_history, file_mutations, file_transfers};
use folders::{
    delivery, folder_options, folder_policies, ignores, invitations, recovery, scans, scheduling,
    selective, sharing,
};
use internal::timestamps;
use managed::{upgrade_receipt, upgrades};
use network::{relay, remote_management, transports};
use sync::{events, local_sync, local_sync_events, local_sync_workflows, sync_observation};

pub use crate::managed::{discard_download_checkpoint, DownloadCheckpoint};
pub use auth::{ApiKey, DeviceId};
pub use client::local_api;
pub use client::{
    Client, ConnectOptions, EngineVersion, InstanceInfo, VersionCompatibility, VersionPolicy,
};
pub use core::{
    capabilities, raw, ByteLimit, ListPage, LocalAbsolutePath, NonZeroPort, NonZeroTimeout,
    PageSize, RelativeSubpath, ResponseLimit,
};
pub use endpoint::{EndpointKind, ManagementEndpoint};
pub use engine_source::LocalProgram;
pub use error::{Error, ErrorCategory, Result};
#[cfg(feature = "download")]
pub use managed::DownloadOptions;
#[cfg(feature = "download")]
pub use managed::ProgramCache;
pub use managed::{ManagedInstance, ManagedOptions};
pub use management_transport::{ManagementProxy, ManagementTransport};
pub use operation_options::{OperationCompletion, OperationOptions};
pub use operation_summary::OperationSummary;
pub use path::{PathStyle, TargetPath};
pub use releases::{OfficialProgram, PinnedVersion, ProgramTarget};
pub use status::FolderId;
/// Check what a request changed and decide how to recover.
///
/// Set a deadline with [`crate::OperationOptions`]. For a settings change,
/// review [`SettingsPreview`] before committing the selected fields.
/// Keep the full report and inspect its [`crate::OperationSummary`].
/// [`OperationDispatch`] and [`OperationReply`] describe the original request.
/// [`OperationObservation`] distinguishes a later snapshot from evidence
/// tied to the original operation. Follow [`OperationNextStep`] before
/// considering another write.
///
/// After a restart, [reopen a private receipt](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/reopen-receipts.md)
/// and check the target independently.
pub mod operation {
    pub use crate::client::ControlIdentityObservation;
    pub use crate::client::SettingsChange;
    pub use crate::client::SettingsCommit;
    pub use crate::client::SettingsField;
    pub use crate::client::SettingsFieldChange;
    pub use crate::client::SettingsFieldResult;
    pub use crate::client::SettingsFieldState;
    pub use crate::client::SettingsPreview;
    pub use crate::client::SettingsStep;
    pub use crate::client::SettingsStepResult;
    pub use crate::client::SettingsTarget;
    pub use crate::client::SettingsValue;
    pub use crate::control_observation::FolderObservation;
    pub use crate::control_observation::FolderObservationPosition;
    pub use crate::control_observation::FolderObservationRefresh;
    pub use crate::control_observation::FolderObservationSnapshot;
    pub use crate::control_observation::FolderObservationUpdate;
    pub use crate::control_observation::{
        FolderObservationGroup, FolderObservationGroupOptions, FolderObservationStart,
        SharedFolderObservation, SharedFolderRefresh, SharedFolderResyncOutcome,
        SharedFolderSnapshot,
    };
    pub use crate::control_operation::ControlOperationEvent;
    pub use crate::control_operation::ControlOperationKind;
    pub use crate::control_operation::ControlOperationReceipt;
    pub use crate::control_operation::ControlOperationResult;
    pub use crate::control_operation::ControlSubmission;
    pub use crate::control_operation::DeviceRemovalProgress;
    pub use crate::control_operation::PreparedControlOperation;
    pub use crate::error::{
        ArtifactKind, CallbackError, CallbackKind, ChangeKind, ErrorContext, ErrorLocation,
        ErrorStage, InputIssue, LimitResource, ObservationIssue, OpaqueError, Precondition,
        ResponseDiagnostic, ResponseIssue, ResponseReceipt, RuntimeUnavailableKind, SafetyRule,
        TransportKind, UnsupportedTransportKind, VersionDiagnostic,
    };
    pub use crate::internal::redact::{PayloadState, SafeTextPreview};
    pub use crate::operation_diagnostics::DownloadStagingToken;
    pub use crate::operation_diagnostics::OperationDiagnosticCause;
    pub use crate::operation_diagnostics::OperationDiagnosticEvent;
    pub use crate::operation_diagnostics::OperationDiagnosticEventKind;
    pub use crate::operation_diagnostics::OperationDiagnosticSnapshot;
    pub use crate::operation_diagnostics::OperationDiagnosticWrite;
    pub use crate::operation_diagnostics::OperationDiagnostics;
    pub use crate::operation_options::CheckpointSink;
    pub use crate::operation_options::ManagementWriteEvidence;
    pub use crate::operation_options::OperationPhase;
    pub use crate::operation_options::ReadRetryDecision;
    pub use crate::operation_summary::OperationDispatch;
    pub use crate::operation_summary::OperationNextStep;
    pub use crate::operation_summary::OperationObservation;
    pub use crate::operation_summary::OperationReply;
    pub use crate::operations::ScanCompletion;
    pub use crate::operations::ScanFolderObservation;
    pub use crate::operations::ScanObservation;
    pub use crate::operations::ScanPhase;
    pub use crate::operations::ScanProgress;
    pub use crate::operations::ScanScope;
    pub use crate::operations::ScanUpdate;
    pub use crate::operations::ScanWorkflowReport;
}
pub(crate) use admin::*;
pub(crate) use capabilities::*;
pub(crate) use devices::*;
pub(crate) use files::*;
pub(crate) use folders::*;
pub(crate) use local_api::*;
pub(crate) use managed::*;
pub use network::RateLimitKibPerSecond;
pub(crate) use network::*;
pub(crate) use operation::*;
pub(crate) use raw::*;
pub(crate) use releases::*;
pub(crate) use sync::*;
/// The official VerySync version (`v2.33.2`) used for compatibility checks.
///
/// Compare this with the engine version when selecting a program. Reading
/// the constant performs no download and says nothing about the features
/// or licenses available on a particular device.
pub const BASELINE_ENGINE_VERSION: &str = "v2.33.2";
