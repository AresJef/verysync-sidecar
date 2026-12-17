//! Asynchronous management of the official VerySync program.
//!
//! Connect to an official VerySync instance to read its status or change its
//! settings. Choose the endpoint and check the device identity before changing
//! files or configuration. Use a managed instance when your application should
//! start and stop a dedicated copy of VerySync.
//!
//! Build and dependency resolution leave the official program, system services
//! and application logging under the caller's control. The stable public Rust
//! API starts at version 0.1.0.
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

#![doc = include_str!("../docs/public/getting-started.md")]
#![doc = include_str!("../docs/public/first-success.md")]
#![doc = include_str!("../docs/public/operation-results.md")]
#![doc = include_str!("../docs/public/reopen-receipts.md")]
#![doc = include_str!("../docs/public/operation-diagnostics.md")]
#![doc = include_str!("../docs/public/managed-instances.md")]
#![doc = include_str!("../docs/public/events.md")]
#![doc = include_str!("../docs/public/long-running-operations.md")]
#![doc = include_str!("../docs/public/sharing.md")]
#![doc = include_str!("../docs/public/devices.md")]
#![doc = include_str!("../docs/public/invitations.md")]
#![doc = include_str!("../docs/public/network.md")]
#![doc = include_str!("../docs/public/transports.md")]
#![doc = include_str!("../docs/public/relay.md")]
#![doc = include_str!("../docs/public/sync-observation.md")]
#![doc = include_str!("../docs/public/scan-control.md")]
#![doc = include_str!("../docs/public/ignore-patterns.md")]
#![doc = include_str!("../docs/public/scheduling.md")]
#![doc = include_str!("../docs/public/selective-sync.md")]
#![doc = include_str!("../docs/public/recovery.md")]
#![doc = include_str!("../docs/public/three-node-relay.md")]
#![doc = include_str!("../docs/public/program-sources.md")]
#![doc = include_str!("../docs/public/program-preparation.md")]
#![doc = include_str!("../docs/public/program-cache.md")]
#![doc = include_str!("../docs/public/program-upgrades.md")]
#![doc = include_str!("../docs/public/file-resources.md")]
#![doc = include_str!("../docs/public/file-transfers.md")]
#![doc = include_str!("../docs/public/file-history.md")]
#![doc = include_str!("../docs/public/configuration.md")]
#![doc = include_str!("../docs/public/management-authentication.md")]
#![doc = include_str!("../docs/public/official-accounts.md")]
#![doc = include_str!("../docs/public/licenses.md")]
#![doc = include_str!("../docs/public/remote-management.md")]
#![doc = include_str!("../docs/public/management-transport.md")]
#![doc = include_str!("../docs/public/gui-listener.md")]
#![doc = include_str!("../docs/public/control-observation.md")]
#![doc = include_str!("../docs/public/control-preview.md")]
#![doc = include_str!("../docs/public/control-preflight.md")]
#![doc = include_str!("../docs/public/target-directories.md")]
#![doc = include_str!("../docs/public/native-helpers.md")]
#![doc = include_str!("../docs/public/native-hardware.md")]
#![doc = include_str!("../docs/public/native-gui-resources.md")]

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

pub use auth::{ApiKey, DeviceId};
pub use client::local_api;
pub use client::{
    Client, ConnectOptions, EngineVersion, InstanceInfo, VersionCompatibility, VersionPolicy,
};
pub use core::{capabilities, raw};
pub use endpoint::{EndpointKind, ManagementEndpoint};
pub use engine_source::LocalProgram;
pub use error::{Error, Result};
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
    /// Persist an owned checkpoint before a control operation proceeds.
    pub type CheckpointSink<'a> = &'a mut (dyn FnMut(
        ControlOperationReceipt,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<()>> + Send + 'a>,
    > + Send);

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
    pub use crate::control_operation::ControlOperationEvent;
    pub use crate::control_operation::ControlOperationKind;
    pub use crate::control_operation::ControlOperationReceipt;
    pub use crate::control_operation::ControlOperationResult;
    pub use crate::control_operation::ControlSubmission;
    pub use crate::control_operation::DeviceRemovalProgress;
    pub use crate::control_operation::PreparedControlOperation;
    pub use crate::error::ResponseDiagnostic;
    pub use crate::operation_diagnostics::DownloadStagingToken;
    pub use crate::operation_diagnostics::OperationDiagnosticCause;
    pub use crate::operation_diagnostics::OperationDiagnosticEvent;
    pub use crate::operation_diagnostics::OperationDiagnosticEventKind;
    pub use crate::operation_diagnostics::OperationDiagnosticSnapshot;
    pub use crate::operation_diagnostics::OperationDiagnosticWrite;
    pub use crate::operation_diagnostics::OperationDiagnostics;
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
