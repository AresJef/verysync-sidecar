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

mod admin;
mod client;
mod core;
mod devices;
mod error;
mod files;
mod folders;
mod internal;
mod managed;
mod network;
mod releases;
mod sync;

use admin::{
    auxiliary, configuration, diagnostics_preferences, gui_listener, gui_preferences, gui_session,
    hardware, ldap, licenses, maintenance, management_auth, official_account, preferences,
    system_preferences,
};
use core::{
    auth, capabilities, control_observation, control_operation, endpoint, engine_source,
    management_transport, operation_diagnostics, operation_options, operation_summary, operations,
    path, raw, status,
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
pub use auxiliary::{
    FolderTemporaryCleanup, NativeFolderOpenLocation, NativeFolderOpenReceipt, NativeGuiMetadata,
    NativeHealth, NativeHealthStatus, NativeMigrationProgress, NativePathWriteability,
    NativeQrCode, NativeRandomString, NativeSystemPaths, NativeUsageReport,
    NativeWallpaperResponse, NativeWallpaperStatus, PendingNativeLink, TargetDirectoryCreation,
    TargetDirectoryEntry, TargetDirectoryLocation, TargetIpLocation, TargetPathBrowseOptions,
    TargetPathCompletions,
};
pub use capabilities::{
    library_capabilities, AdvisoryStatus, Capability, CapabilityReport, ImplementationStatus,
    InstanceConditions, InstanceObservation, KnownUpstreamLimit, LibraryCapability,
    OperationPreflightReport, PreflightLicense, PreflightObservation, PreflightReadAccess,
    PreflightReads, TargetSnapshot, TargetValidation, UpgradePreflightSource,
    UpgradeSourceEvidence, VerificationStatus,
};
pub use client::{
    Client, ConnectOptions, ControlIdentityObservation, DeviceRemovalEffect, DeviceRemovalRecovery,
    EngineVersion, GuiListenerRecovery, InstanceInfo, LocalApiClient, LocalApiConnectOptions,
    LocalApiExitAcknowledgement, LocalApiExitAction, LocalApiFolder,
    LocalApiFolderCollectionUpdate, LocalApiHardware, LocalApiHistoryFilter, LocalApiHistoryPage,
    LocalApiHistoryRecord, LocalApiPeer, LocalApiScanAcknowledgement,
    LocalApiUpgradeAcknowledgement, SettingsChange, SettingsCommit, SettingsField,
    SettingsFieldChange, SettingsFieldResult, SettingsFieldState, SettingsPreview, SettingsStep,
    SettingsStepResult, SettingsTarget, SettingsValue, VersionCompatibility, VersionPolicy,
};
pub use configuration::{
    ConfigurationSaveReport, ConfigurationScope, ConfigurationSectionUpdate, ConfigurationSnapshot,
    ConfigurationSyncState, ConfigurationUpdate, DiskFreeRequirement, DiskSpaceUnit,
    FolderDefaults, FolderDefaultsPatch, GeneralOptions, GeneralOptionsPatch,
    GuiConfigurationReplacement,
};
pub use control_observation::{
    FolderObservation, FolderObservationPosition, FolderObservationRefresh,
    FolderObservationSnapshot, FolderObservationUpdate,
};
pub use control_operation::{
    ControlOperationEvent, ControlOperationKind, ControlOperationReceipt, ControlOperationResult,
    ControlSubmission, DeviceRemovalProgress, PreparedControlOperation,
};
pub use delivery::{
    DeliveryBatch, DeliveryEvidence, DeliveryEvidenceSource, DeliveryFile, DeliveryFileOutcome,
    DeliveryFileReport, DeliveryReceipt, DeliveryRecipientReport, DeliveryReport,
    DeliveryScanReport, DeliveryVerification,
};
pub use device_options::{DeviceAdvancedConfig, DeviceAdvancedPatch, IntroductionSource};
pub use devices::{
    CreateDeviceOptions, DeviceCompression, DeviceConfig, DeviceDefaults, DevicePatch,
    DeviceRemoval, DeviceUpdate, DeviceWorkflowOutcome, DeviceWorkflowReport,
};
pub use diagnostics_preferences::{CrashReportingPatch, DiagnosticsOptions};
pub use directory_creation::{DirectoryCreationReport, DirectoryTarget};
pub use endpoint::{EndpointKind, ManagementEndpoint};
pub use engine_source::{EngineSource, LocalProgram, ProgramInfo};
pub use error::{Error, ManagedStateLock, ProcessDiagnostic, ResponseDiagnostic, Result};
pub use events::{
    EngineEvent, EventCursor, EventFilter, EventGap, EventGapReason, EventKind, EventOptions,
    EventSource, EventStreamItem, EventSubscription,
};
pub use file_history::{
    ArchivedFileVersion, AuditHistoryPage, AuditHistoryResetOutcome, AuditHistoryResetReport,
    AuditHistoryRetention, AuditHistorySettings, AuditHistoryUpdate, DirectoryVersionOrder,
    ExternalVersioningCommand, FileVersionRestore, FileVersionRestoreReport, FolderVersionHistory,
    FolderVersioningConfiguration, FolderVersioningPolicy, FolderVersioningUpdate,
    RestoreFileExpectation, RestoreFileObservation, VerifiedRestoreReport,
    VerifiedRestoreSelection, VersionArchiveLocation, VersionedDirectory, VersioningChangeReport,
    VersioningTarget,
};
pub use file_mutations::{
    ResourceConflictPolicy, ResourceDeleteScope, ResourceMutation, ResourceRelocationOutcome,
    ResourceRelocationReport, ResourceRemoval, ResourceRemovalOutcome, ResourceRemovalReport,
};
pub use file_transfers::{
    ResourceArchiveFormat, ResourceByteRange, ResourceDownload, ResourceTransferOptions,
    ResourceUpload, ResourceUploadConflict, VerifiedDownloadOptions, VerifiedDownloadReport,
    VerifiedUploadOutcome, VerifiedUploadReport,
};
pub use files::{
    ResourceChecksum, ResourceFileState, ResourceInfo, ResourcePath, ResourcePreview,
    ResourceVolume, ResourceVolumeId,
};
pub use folder_options::{FolderAdvancedConfig, FolderAdvancedPatch};
pub use folder_policies::{
    BlockPullOrder, CopyRangeMethod, ExtendedAttributeFilter, ExtendedAttributeRule, FolderType,
};
pub use folders::{
    CreateFolderOptions, FolderConfig, FolderConfigurationOutcome, FolderConfigurationReport,
    FolderPatch, FolderRemoval, FolderRuntimeObservation, FolderUnregistrationOutcome,
    FolderUnregistrationReport, FolderUpdate,
};
pub use gui_listener::{
    GuiListenAddress, GuiListenerConfig, GuiListenerPatch, GuiListenerUpdate, GuiSocketPermissions,
};
pub use gui_preferences::{GuiPreferences, GuiPreferencesPatch, GuiPreferencesUpdate};
pub use gui_session::{
    GuiCredentialUpdate, GuiCredentialWorkflowReport, GuiCredentials, GuiLoginError,
    GuiLoginOptions, GuiLoginPhase, GuiLogoutOutcome, GuiLogoutReceipt, GuiLogoutReport,
    GuiSession,
};
pub use hardware::{
    NativeBlockDisk, NativeBlockHardware, NativeBlockPartition, NativeCpuCore, NativeCpuHardware,
    NativeCpuPackage, NativeMemoryHardware, NativeMemoryModule, NativeNetworkHardware,
    NativeNetworkInterface, NativeNicCapability,
};
pub use ignores::{
    IgnoreChange, IgnoreDefaults, IgnorePatterns, IgnoreReadback, IgnoreSnapshot, IgnoreUpdate,
    IgnoreWorkflowReport,
};
pub use invitations::{
    DeviceIgnoreUpdate, FolderIntroductionChange, FolderIntroductionObservationError,
    FolderIntroductionReadStage, FolderIntroductionReport, FolderPeerChange,
    FolderPeerEncryptionUpdate, FolderPeerUpdate, FolderPeerWorkflowReport, IgnoredDevice,
    IgnoredFolder, IgnoredFolderUpdate, PendingDeviceInfo, PendingDismissal, PendingFolderOffer,
    PendingFolderOffers,
};
pub use ldap::{GuiAuthModeUpdate, LdapConfiguration, LdapPatch, LdapTransport};
pub use licenses::{
    LicenseChange, LicenseEntries, LicenseExpiry, LicenseRecord, LicenseRequestKind, LicenseStatus,
    LicenseWorkflowReport, ProLicenseObservation,
};
pub use local_sync::{
    CreateLocalSyncJob, LocalSyncAction, LocalSyncActionRange, LocalSyncActionResult,
    LocalSyncCalendarRule, LocalSyncCalendarRuleInfo, LocalSyncConfiguration,
    LocalSyncConflictPolicy, LocalSyncConflictResolution, LocalSyncConflictSide,
    LocalSyncControlReceipt, LocalSyncHealth, LocalSyncHistory, LocalSyncHistoryRecord,
    LocalSyncJob, LocalSyncJobId, LocalSyncJobPatch, LocalSyncJobRemoval, LocalSyncJobUpdate,
    LocalSyncMarkerRepair, LocalSyncMode, LocalSyncOperation, LocalSyncOperationControl,
    LocalSyncOperationId, LocalSyncPreview, LocalSyncPreviewId, LocalSyncProgress, LocalSyncRun,
    LocalSyncRunId, LocalSyncSchedule, LocalSyncSelection, LocalSyncSelectionSummary,
    LocalSyncStatus, LocalSyncSummary, StorageDirectory, StorageEndpoint, StorageEntry,
    StorageProbe, StorageProtocol,
};
pub use local_sync_events::{
    LocalSyncEvent, LocalSyncEventBatch, LocalSyncEventCancellation, LocalSyncEventCursor,
    LocalSyncEventGap, LocalSyncEventOptions, LocalSyncEventStreamItem, LocalSyncEventSubscription,
};
pub use local_sync_workflows::{
    LocalSyncConflictReport, LocalSyncPreviewReport, LocalSyncRegistrationChange,
    LocalSyncRegistrationChangeReport, LocalSyncRegistrationOutcome, LocalSyncRegistrationReport,
    LocalSyncRepairAction, LocalSyncRepairReply, LocalSyncRepairReport, LocalSyncRunControlOutcome,
    LocalSyncRunControlReport, LocalSyncRunEffect, LocalSyncRunOutcome, LocalSyncRunReceipt,
    LocalSyncRunReport, LocalSyncWorkflowOptions,
};
pub use maintenance::{
    CoreDiagnostics, CoreErrorLog, CoreLogChange, CoreLogChangeReport, CoreLogEntry, CoreLogLevel,
    CoreLogLevelUpdate, CoreLogLevels, CoreLogObservation, CoreLogSnapshot, CoreLogText,
    CoreMetricsSnapshot, CoreProfile, CoreProfileRequest, CoreSupportBundle,
    IndexResetAcknowledgement, IndexResetScope,
};
pub use managed::{
    apply_state_copy_cleanup, inspect_download_staging, inspect_state_copies,
    preview_state_copy_cleanup, reclaim_download_staging, DatabaseCommand, DatabaseCommandExit,
    DatabaseCommandOutcome, DatabaseCountRow, DownloadStagingEntry, DownloadStagingId,
    DownloadStagingReclaim, DownloadStagingState, KernelUpgradeCommand, KernelUpgradeExit,
    ManagedExit, ManagedInstance, ManagedLifetime, ManagedLogError, ManagedLogHealth,
    ManagedOptions, ManagedStartError, ManagedUpgradeChecks, NativeBrowserExit,
    NativeBrowserOutcome, NativeCompletionAction, NativeCompletionExit, NativeCompletionOutcome,
    NativeStoragePaths, NativeStoragePathsExit, NativeStoragePathsOutcome, NativeWatchLimitExit,
    NativeWatchLimitObservation, NativeWatchLimitOutcome, ProgramTransition, StateBackup,
    StateBackupInfo, StateBackupOptions, StateCopyCleanupPlan, StateCopyCleanupResult,
    StateCopyEntry, StateCopyInventory, StateCopyKind, StateCopyPolicy, StateCopyRecoveryWitness,
};
#[cfg(feature = "download")]
pub use managed::{
    CacheGeneration, CacheGenerationRole, CacheInventory, CachePolicy, CacheProgramReference,
    CacheStatus, CachedProgram, ProgramCache,
};
#[cfg(feature = "download")]
pub use managed::{DownloadOptions, PreparedProgram};
pub use managed::{
    KernelInstallationEffect, KernelInstallationOutcome, KernelInstallationReport,
    KernelReadinessOutcome, KernelReadinessReport, UpgradeProgramMatch, UpgradeProgramObservation,
    UpgradeProgramUncertainty,
};
pub use managed::{
    ManagedControlGeneration, ManagedExitObservation, ManagedExitObservationOutcome,
    ManagedGenerationStatus, ManagedLifecycleEffect, ManagedRestartReport, ManagedShutdownReport,
    ShutdownRequestEvidence,
};
pub use management_auth::{ApiKeyRotation, GuiAuthMode, GuiAuthenticationConfig};
pub use management_transport::{ManagementProxy, ManagementTransport};
pub use network::{
    ConnectionSnapshot, ConnectionTotals, DeviceTransport, DiscoveryRecord, ListenerStatus,
    NetworkConfig, NetworkPatch, NetworkUpdate, PeerConnection, PeerConnectionType,
};
pub use official_account::{
    OfficialAccountChange, OfficialAccountCredentials, OfficialAccountState, OfficialAccountStatus,
    OfficialAccountWorkflowOutcome, OfficialAccountWorkflowReport,
};
pub use operation_diagnostics::{
    DownloadStagingToken, OperationDiagnosticCause, OperationDiagnosticEvent,
    OperationDiagnosticEventKind, OperationDiagnosticSnapshot, OperationDiagnosticWrite,
    OperationDiagnostics,
};
pub use operation_options::{
    ManagementWriteEvidence, OperationCompletion, OperationOptions, OperationPhase,
    ReadRetryDecision,
};
pub use operation_summary::{
    OperationDispatch, OperationNextStep, OperationObservation, OperationReply, OperationSummary,
};
pub use operations::{
    ScanCompletion, ScanFolderObservation, ScanObservation, ScanPhase, ScanProgress, ScanScope,
    ScanUpdate, ScanWorkflowReport,
};
pub use path::{PathStyle, TargetPath};
pub use preferences::{PreferenceChange, PreferenceReadback, PreferenceReport, PreferenceRuntime};
pub use raw::{RawMethod, RawRequest, RawResponse, RequestEffect};
pub use recovery::{
    FolderRecovery, FolderRecoveryReport, MarkerRepairReport, MarkerRepairResult, RecoveredFile,
    RecoveryReadback,
};
pub use relay::{
    RelayProbe, RelayProbeResult, RelayRuntimeOptions, RelayServerConfig, RelayServerPatch,
    RelayServerStatus, RelayServerUpdate,
};
pub use releases::{
    official_programs, ArchiveFormat, BuildVariant, OfficialProgram, PinnedProgramSpec,
    PinnedVersion, ProgramAbi, ProgramArchitecture, ProgramOs, ProgramTarget,
};
pub use remote_management::DeviceTunnelProbe;
pub use scans::{FolderScanConfig, FolderScanPatch, FolderScanUpdate};
pub use scheduling::{
    BandwidthPatch, BandwidthUpdate, FilePriorityReport, FilePriorityState, FolderPullOrder,
    FolderSchedulingConfig, FolderSchedulingUpdate, GlobalBandwidthConfig,
};
pub use selective::{
    FolderSelectiveConfig, FolderSelectiveUpdate, SelectiveAcknowledgement, SelectiveAction,
    SelectiveBrowseOptions, SelectiveEntry, SelectiveMatch, SelectivePathOutcome,
    SelectivePathReport, SelectiveScope, SelectiveSearchOptions, SelectiveSearchPage,
    SelectiveTree,
};
pub use sharing::{
    GeneratedShare, JoinFolderOptions, JoinFolderResult, JoinPeerObservation, ShareKey,
    SharePermission, ValidatedShare,
};
pub use status::{FolderId, FolderState, FolderStatus, SystemPing, SystemStatus};
pub use sync_observation::{
    CompletionSnapshot, DeviceStatistics, FileDownloadProgress, FolderDownloadProgress,
    FolderErrorPage, FolderStatistics, FolderSyncError, IndexBrowseOptions, IndexFileAvailability,
    IndexFileInfo, IndexFileMetadata, IndexFileSignature, IndexTree, IndexTreeEntry,
    LastFileObservation, ListPage, NeedPage, SyncFile, SyncFileKind, SyncFilePage,
};
pub use system_preferences::{NativePathSelection, SystemPreferences, SystemPreferencesPatch};
pub use transports::{
    TrackerStatus, TransportConfig, TransportPatch, TransportStatus, TransportUpdate,
};
pub use upgrade_receipt::{
    UpgradeAction, UpgradeCheckpoint, UpgradeCheckpointStage, UpgradeDispatch,
    UpgradeOperationResult, UpgradeOutcome, UpgradeReceipt, UpgradeRequestEvidence,
};
pub use upgrades::{FailedUpgradeRead, KernelUpgradeCheck, UpgradeQueryReport};

/// The fixed upstream version selected for initial compatibility acceptance.
///
/// This identifies a test baseline, not an automatic download or a claim that
/// every feature and platform has passed acceptance.
pub const BASELINE_ENGINE_VERSION: &str = "v2.33.2";
