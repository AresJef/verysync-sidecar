#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! Asynchronous management of the official VerySync program.
//!
//! Connect to an official VerySync instance to read its status or change its
//! settings. Choose the endpoint and check the device identity before changing
//! files or configuration. Use a managed instance when your application should
//! start and stop a dedicated copy of VerySync.
//!
//! Build and dependency resolution leave the official program, system services
//! and application logging under the caller's control. Use [Client::connect] on
//! your Tokio runtime and verify [Client::system_status] before writing.
//!
//! ```
//! use verysync_sidecar::{EndpointKind, ManagementEndpoint, PathStyle, TargetPath};
//!
//! let endpoint = ManagementEndpoint::http("https://synthetic.invalid/control")?;
//! assert_eq!(endpoint.kind(), EndpointKind::RemoteHttp);
//! let path = TargetPath::remote(PathStyle::Windows, r"C:\Synthetic Data")?;
//! assert_eq!(path.to_protocol()?, r"C:\Synthetic Data");
//! # Ok::<(), verysync_sidecar::Error>(())
//! ```
//!
//! ## Production risks in VerySync v2.33.2
//!
//! * The official upgrade feed hardcodes plaintext HTTP and lacks a Windows ARM64 package. Supply independently verified pins.
//! * On Windows, directory move-with-merge and recursive deletion can return HTTP 500 after moving or deleting children while leaving the directory behind. Inspect the filesystem before deciding how to proceed.
//! * Local Sync SFTP does not verify host keys. Avoid it where peer authentication is required.
//! * Strict LDAP StartTLS always fails. Keep certificate verification enabled.
//! * Configuration writes can return HTTP 200 without taking effect. Verify stored fields and runtime behavior separately.
//! * Background CDN and telemetry connections can leave the host. Enforce outbound policy with the host firewall.
//!
//! ## Find an operation
//!
//! Use [folders], [devices] and [files] for registrations and data, [sync] for
//! events and Local Sync, [network] and [admin] for settings, and [operation]
//! for evidence. See [managed] and [releases] for owned processes and pins,
//! [local_api] for the alternate protocol, [capabilities] for supported actions
//! and [raw] for explicit low-level requests.
//!
//! Read the [0.1 to 0.2 migration guide](https://github.com/AresJef/verysync-sidecar/blob/main/docs/public/migration-0.1-to-0.2.md),
//! the [0.2 to 0.3 migration guide](https://github.com/AresJef/verysync-sidecar/blob/main/docs/public/migration-0.2-to-0.3.md)
//! and the [error handling guide](https://github.com/AresJef/verysync-sidecar/blob/main/docs/public/error-handling.md).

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
/// Operation budgets, observations, approval, and durable evidence.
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
/// The fixed upstream version selected for initial compatibility acceptance.
///
/// This identifies a test baseline, not an automatic download or a claim that
/// every feature and platform has passed acceptance.
pub const BASELINE_ENGINE_VERSION: &str = "v2.33.2";
