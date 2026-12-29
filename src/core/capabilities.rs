//! Check what the SDK implements and what the selected device has shown.
//!
//! Start with [`library_capabilities`] for the SDK inventory. Use
//! [`Client::capabilities`](crate::Client::capabilities) for the connected target.
//! Recorded validation applies only to the listed conditions.
//!
//! Before a specific operation, choose [`PreflightReads::None`] for existing
//! evidence or [`PreflightReads::SelectedOperation`] for fresh checks.
//! Inspect [`OperationPreflightReport`] for unknown access or license conditions.
//! Even a successful read leaves write permission unproven.
//!
//! See [preflight choices](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/control-preflight.md).

use crate::{
    DeviceId, EndpointKind, Error, InstanceInfo, KernelUpgradeCheck, OfficialProgram,
    PinnedVersion, ProgramTarget, VersionCompatibility, BASELINE_ENGINE_VERSION,
};
use std::fmt;

/// A library capability family. Raw transport does not implement other families.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capability {
    /// Authenticated connection and identity/version policy.
    Connection,
    /// Fresh version queries.
    Version,
    /// Fresh system status.
    SystemStatus,
    /// Folder activity/counter snapshots.
    FolderStatus,
    /// Folder configuration queries.
    FolderConfiguration,
    /// Guarded folder registration.
    FolderCreation,
    /// Partial label and folder-pause settings.
    FolderLabelPause,
    /// Unregistering while retaining files.
    FolderUnregisterKeepFiles,
    /// Management failure, deadline and cancellation semantics.
    ManagementErrors,
    /// Explicit constrained raw requests.
    RawManagement,
    /// Owned startup, shutdown and restart; full lifecycle validation is pending.
    ManagedRuntime,
    /// Resumable engine events.
    Events,
    /// Observable long-running work.
    ObservableTasks,
    /// Peer sharing and P2P controls.
    PeerSharing,
    /// Remote device configuration, distinct from live connection or transfer state.
    DeviceConfiguration,
    /// Trust a configured introducer and observe native device and folder associations.
    DeviceIntroduction,
    /// Pending folder offers, per-peer ignores and explicit local folder associations.
    FolderInvitations,
    /// Per-association encryption password selection and credential-free readback.
    FolderPeerEncryption,
    /// Pending-device records; nonempty native validation remains pending.
    PendingDeviceRecords,
    /// Persistent ignored identities; live rejection remains a separate observation.
    DeviceIgnores,
    /// Network settings and actual TCP, listener and discovery-cache snapshots.
    /// Local discovery, announcements and other transports have separate gates.
    NetworkControl,
    /// Explicit transport settings and actual tracker/NAT snapshots; positive
    /// registration, mapping and WAN traversal have separate evidence gates.
    TransportControl,
    /// Official relay server settings, runtime and explicit network probes.
    RelayServer,
    /// Fresh completion, need/change pages, statistics and actual file errors.
    SyncObservation,
    /// Relative subpath/all-folder scan requests and partial scan scheduling.
    ScanControl,
    /// Exact ignore-file replacement, parser state and built-in default reset.
    IgnorePatterns,
    /// File pull order, explicit priority pages and global/per-device limits.
    TransferScheduling,
    /// Actual selective index trees, search pages and selective-mode settings.
    SelectiveBrowse,
    /// Explicit conditional selection requests; licensed effects unverified.
    LicensedSelectiveSelection,
    /// Explicit tracked-change reversion, authority override and marker repair.
    FolderRecovery,
    /// Explicit program sources, optional acquisition/cache and upgrade calls.
    EngineDownloadUpgrade,
    /// Explicit offline private-state snapshots and fresh-directory restoration.
    StateBackupRestore,
    /// File management and history.
    FileHistory,
    /// Native local file-manager mounts, bounded metadata and remote checksums.
    ResourceBrowse,
    /// Explicit bounded file streaming, ranges and native archives.
    ResourceTransfer,
    /// Explicit native directory/file changes, collisions and destructive removal.
    ResourceMutation,
    /// Explicit core logs, package levels, diagnostic locations, native profiles
    /// and authenticated metrics. Destructive maintenance has separate gates.
    CoreMaintenance,
    /// Explicit synchronization-index reset requests and restart acknowledgements.
    SynchronizationIndexReset,
    /// Explicit stopped-owner native statistics, counts, file metadata and reset.
    OfflineDatabaseMaintenance,
    /// Remaining advanced folder settings.
    AdvancedFolderSettings,
    /// Creation templates for future folders and devices.
    CreationDefaults,
    /// Identity-bound complete saves and scoped general option changes.
    FullConfiguration,
    /// Native configuration application flag, separate from persistence.
    ConfigurationApplication,
    /// Diagnostic preferences, separate from actual report transmission.
    DiagnosticPreferences,
    /// Native engine-event audit, thumbnail and proxy configuration selections.
    SystemPreferences,
    /// Explicit API-key rotation and read-only reauthentication of the same instance.
    ManagementKeyRotation,
    /// Local GUI credential configuration and explicit native cookie sessions.
    GuiAuthentication,
    /// Native GUI preferences and same-endpoint reload reconciliation.
    GuiPreferences,
    /// Explicit native GUI listener/TLS and Unix socket permission controls.
    GuiListener,
    /// Native directory configuration and GUI LDAP-mode selection.
    LdapAuthentication,
    /// Account, configuration and commercial authorization.
    AccountLicense,
    /// Separate native Local-API version/status connection and bounded raw scope;
    /// licensed Local-API operations retain independent acceptance gates.
    LocalApiConnection,
    /// Explicit official-account status, login and logout, separate from GUI auth.
    OfficialAccount,
    /// Native license metadata and explicitly selected refresh/trial requests.
    LicenseControl,
    /// Storage protocol integrations.
    StorageProtocols,
    /// LocalSync controls.
    LocalSync,
    /// Enterprise and official remote management.
    EnterpriseRemoteManagement,
    /// Explicit native peer tunnel probes and target-identity gateway connections.
    RemoteManagement,
    /// Per-connection trusted certificates and explicit HTTP(S) proxy routing.
    ManagementTransport,
    /// Other explicit system and resource operations.
    AuxiliaryControls,
}

/// What this library currently provides for a family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImplementationStatus {
    /// Typed callable interfaces exist for the stated narrow family.
    Typed,
    /// Transport passthrough exists, with caller-interpreted protocol results.
    RawTransport,
    /// Product interfaces for this family have not been implemented.
    NotImplemented,
}

/// Recorded library validation, independent of a current instance's permissions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationStatus {
    /// Real public API effects passed in the stated native scope.
    NativeEvidence {
        /// The exact engine baseline.
        engine_version: &'static str,
        /// The source-linked native workflow run.
        evidence_url: &'static str,
        /// The actual platform/transport scope of that evidence.
        scope: &'static str,
    },
    /// Source exists while required final-source evidence remains pending.
    Pending,
    /// No product acceptance has run for this unimplemented family.
    NotRun,
}

/// One immutable entry in the library's narrow implementation catalog.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LibraryCapability {
    /// The family being described.
    pub capability: Capability,
    /// Code availability, separate from verification or runtime permission.
    pub implementation: ImplementationStatus,
    /// Recorded acceptance and its explicit limits.
    pub verification: VerificationStatus,
}

const NATIVE_SCOPE: &str = "Default TLS-feature build; matched controller/engine macOS, Windows or Linux on amd64/arm64; Unix sockets on macOS/Linux and loopback HTTP on Windows; selected modern hosted runners, not minimum-OS or cross-network acceptance";
const CORE_EVIDENCE: &str = "https://github.com/AresJef/verysync-sidecar/actions/runs/43212477622";
const PEER_EVIDENCE: &str = "https://github.com/AresJef/verysync-sidecar/actions/runs/44292513846";

const fn typed(capability: Capability) -> LibraryCapability {
    typed_native(
        capability,
        BASELINE_ENGINE_VERSION,
        CORE_EVIDENCE,
        NATIVE_SCOPE,
    )
}

const fn typed_native(
    capability: Capability,
    engine_version: &'static str,
    evidence_url: &'static str,
    scope: &'static str,
) -> LibraryCapability {
    LibraryCapability {
        capability,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::NativeEvidence {
            engine_version,
            evidence_url,
            scope,
        },
    }
}
const fn planned(capability: Capability) -> LibraryCapability {
    LibraryCapability {
        capability,
        implementation: ImplementationStatus::NotImplemented,
        verification: VerificationStatus::NotRun,
    }
}
static CATALOG: &[LibraryCapability] = &[
    typed(Capability::Connection),
    typed(Capability::Version),
    typed(Capability::SystemStatus),
    typed(Capability::FolderStatus),
    typed(Capability::FolderConfiguration),
    typed(Capability::FolderCreation),
    typed(Capability::FolderLabelPause),
    typed(Capability::FolderUnregisterKeepFiles),
    typed(Capability::ManagementErrors),
    LibraryCapability {
        capability: Capability::RawManagement,
        implementation: ImplementationStatus::RawTransport,
        verification: VerificationStatus::NativeEvidence {
            engine_version: BASELINE_ENGINE_VERSION,
            evidence_url: CORE_EVIDENCE,
            scope: NATIVE_SCOPE,
        },
    },
    LibraryCapability {
        capability: Capability::ManagedRuntime,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::Events,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::ObservableTasks,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::PeerSharing,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::DeviceConfiguration,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    typed_native(
        Capability::DeviceIntroduction,
        "v2.33.2",
        PEER_EVIDENCE,
        "Isolated loopback on standard macOS, Windows and Linux AMD64/ARM64: native introduction, withdrawal, retained association across a fresh session, direct TCP transfer, and normal fixture shutdown after explicit disconnection in the withdrawal case",
    ),
    LibraryCapability {
        capability: Capability::FolderInvitations,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    typed_native(
        Capability::FolderPeerEncryption,
        "v2.33.2",
        PEER_EVIDENCE,
        "Isolated loopback on standard macOS, Windows and Linux AMD64/ARM64: set and clear on an existing association, wrong-password rejection, and exact recovery from an encrypted replica after the source exits",
    ),
    LibraryCapability {
        capability: Capability::PendingDeviceRecords,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::DeviceIgnores,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::EngineDownloadUpgrade,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::StateBackupRestore,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::NetworkControl,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::ResourceTransfer,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::ResourceMutation,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::SynchronizationIndexReset,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::OfflineDatabaseMaintenance,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::CoreMaintenance,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::FileHistory,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::ResourceBrowse,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::TransportControl,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::RelayServer,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::AdvancedFolderSettings,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::SyncObservation,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::CreationDefaults,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::ConfigurationApplication,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    planned(Capability::AccountLicense),
    LibraryCapability {
        capability: Capability::LocalApiConnection,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::LicenseControl,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::OfficialAccount,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::SystemPreferences,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::GuiPreferences,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::DiagnosticPreferences,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::LdapAuthentication,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::GuiAuthentication,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::ManagementKeyRotation,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::FullConfiguration,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::ScanControl,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::StorageProtocols,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::IgnorePatterns,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::LocalSync,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::TransferScheduling,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::GuiListener,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    planned(Capability::EnterpriseRemoteManagement),
    LibraryCapability {
        capability: Capability::ManagementTransport,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::RemoteManagement,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::SelectiveBrowse,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    LibraryCapability {
        capability: Capability::LicensedSelectiveSelection,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
    planned(Capability::AuxiliaryControls),
    LibraryCapability {
        capability: Capability::FolderRecovery,
        implementation: ImplementationStatus::Typed,
        verification: VerificationStatus::Pending,
    },
];

/// Inspect library code/evidence without I/O or a running engine.
pub fn library_capabilities() -> &'static [LibraryCapability] {
    CATALOG
}

/// Whether a handshake snapshot falls inside the recorded native test scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetValidation {
    /// Version, OS/architecture and transport coordinates match recorded scope.
    ///
    /// This does not verify the current OS version, translation environment or
    /// network. Those remain limited to the evidence's stated runner scope.
    MatchesRecordedCoordinates,
    /// This combination is unverified; this does not mean it is unsupported.
    OutsideNativeEvidence,
}

/// An instance condition, distinct from code availability and test history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstanceObservation {
    /// This specific condition was observed during connection, not probed again.
    ObservedAtHandshake,
    /// No applicable observation is available; no availability is inferred.
    Unknown,
    /// Explicit negative evidence establishes that a condition is unavailable.
    KnownUnavailable,
}

/// Conditions observed or left unknown for this connection's instance snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InstanceConditions {
    /// Management authentication was observed at connection time.
    pub authentication: InstanceObservation,
    /// Per-operation permissions have not been probed by this report.
    pub operation_authorization: InstanceObservation,
    /// Commercial license status has not been inferred from status or HTTP 403.
    pub commercial_license: InstanceObservation,
}

/// Target/controller values used to compare the handshake to recorded scope.
#[derive(Clone)]
pub struct TargetSnapshot {
    /// Actual upstream version captured during connection.
    pub engine_version: String,
    /// Actual upstream OS captured during connection.
    pub engine_os: String,
    /// Actual upstream architecture captured during connection.
    pub engine_arch: String,
    /// The controller binary's OS.
    pub controller_os: &'static str,
    /// The controller binary's architecture.
    pub controller_arch: &'static str,
    /// Selected connection transport class, without an address or credential.
    pub transport: EndpointKind,
    /// Whether this connection's HTTP scheme uses TLS.
    pub https: bool,
    /// Whether this build enables the TLS feature used in native acceptance.
    pub tls_feature: bool,
}
impl fmt::Debug for TargetSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TargetSnapshot")
            .field("controller_os", &self.controller_os)
            .field("controller_arch", &self.controller_arch)
            .field("transport", &self.transport)
            .field("https", &self.https)
            .field("tls_feature", &self.tls_feature)
            .finish_non_exhaustive()
    }
}

/// Snapshot report; obtaining it sends no request or commercial-feature probe.
#[derive(Clone, Debug)]
#[must_use]
pub struct CapabilityReport {
    /// This crate's version, independent of the engine version.
    pub library_version: &'static str,
    /// Exact narrow implementation and recorded validation entries.
    pub library: &'static [LibraryCapability],
    /// The connection-time target/controller snapshot.
    pub target: TargetSnapshot,
    /// Whether that snapshot is in the stated native test scope.
    pub target_validation: TargetValidation,
    /// Instance authentication and explicitly unknown optional conditions.
    pub instance: InstanceConditions,
}
impl CapabilityReport {
    pub(crate) fn build(instance: &InstanceInfo, transport: EndpointKind, https: bool) -> Self {
        let target = TargetSnapshot {
            engine_version: instance.version.version.clone(),
            engine_os: instance.version.os.clone(),
            engine_arch: instance.version.arch.clone(),
            controller_os: std::env::consts::OS,
            controller_arch: std::env::consts::ARCH,
            transport,
            https,
            tls_feature: cfg!(feature = "tls"),
        };
        let target_validation = classify_target(&target);
        Self {
            library_version: env!("CARGO_PKG_VERSION"),
            library: CATALOG,
            target,
            target_validation,
            instance: InstanceConditions {
                authentication: InstanceObservation::ObservedAtHandshake,
                operation_authorization: InstanceObservation::Unknown,
                commercial_license: InstanceObservation::Unknown,
            },
        }
    }
}

/// Explicit selection of the requests an operation preflight may make.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PreflightReads {
    /// Use the existing handshake and recorded evidence with zero network requests.
    #[default]
    None,
    /// Check the selected operation using its documented, bounded reads.
    SelectedOperation,
}

/// The upgrade path being evaluated independently of other sources.
#[non_exhaustive]
#[derive(Clone, Copy, Debug)]
pub enum UpgradePreflightSource<'a> {
    /// The running engine's own release provider.
    ServerProvider,
    /// A pinned tuple from the SDK's bundled official catalog.
    FixedArchive {
        /// Version selected explicitly by the caller.
        version: &'a PinnedVersion,
        /// Exact artifact OS, architecture and build variant.
        target: ProgramTarget,
    },
    /// A caller-selected URL path, without supplying or opening the URL.
    ExplicitUrl,
}

/// Evidence about the selected upgrade path.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub enum UpgradeSourceEvidence {
    /// The running engine's provider is separate from the fixed artifact catalog.
    ServerProvider {
        /// The documented v2.33.2 provider feed omitted this Windows ARM64 target.
        /// Later provider responses are separate observations.
        recorded_windows_arm64_gap: bool,
        /// Release metadata from the explicit live check, when it succeeded.
        observed_release: Option<KernelUpgradeCheck>,
    },
    /// The exact pinned artifact is listed. No local or remote file was read.
    FixedArchiveListed {
        /// The target, version, archive bounds and checksum from the bundled catalog.
        program: Box<OfficialProgram>,
        /// The artifact's OS and architecture match the reported engine labels.
        /// Build variant, host ABI and installation remain separate conditions.
        matches_target_os_arch: bool,
    },
    /// The exact version and target tuple is absent from the bundled catalog.
    FixedArchiveUnlisted {
        /// The version itself exists in the catalog.
        version_listed: bool,
    },
    /// The URL and its content have not been inspected.
    ExplicitUrlUninspected,
}

/// Permission observed by the selected read.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreflightReadAccess {
    /// The documented reads completed.
    Observed,
    /// The endpoint requested authentication.
    AuthenticationRequired {
        /// The returned HTTP status.
        http_status: u16,
    },
    /// The endpoint refused access without establishing a specific licensing requirement.
    Denied {
        /// The returned HTTP status.
        http_status: u16,
    },
    /// The selected read returned its explicit native licensing refusal.
    LicenseDenied,
    /// The reads could not establish access for this operation.
    Inconclusive,
}

/// Commercial access evidence scoped to the selected Local-API need page.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreflightLicense {
    /// No conclusion about this entitlement is available.
    Unobserved,
    /// The selected page was accepted at the observed time.
    SelectedReadAccepted,
    /// The fixed native API reported a specific entitlement refusal.
    ExplicitlyDenied {
        /// The HTTP status delivering the native refusal.
        http_status: u16,
        /// The exact native refusal code.
        native_code: i64,
    },
}

/// Result and wall-clock completion time of explicitly authorized reads.
#[non_exhaustive]
#[derive(Debug)]
pub struct PreflightObservation {
    /// Local wall-clock time when the attempts finished.
    pub observed_at: std::time::SystemTime,
    /// Required identity and version reads matched the existing handshake.
    /// A separate borrowed connection cannot verify process generation.
    pub identity_verified: bool,
    /// Permission or access evidence from these reads.
    pub permission: PreflightReadAccess,
    /// Scope-limited licensing evidence from these reads.
    pub license: PreflightLicense,
    /// Original typed failure, if present. Inspect protected details explicitly.
    pub issue: Option<Error>,
}

impl PreflightObservation {
    pub(crate) fn from_read(
        result: crate::Result<()>,
        identity_verified: bool,
        local_need: bool,
    ) -> Self {
        let (permission, license) = match &result {
            Ok(()) if local_need => (
                PreflightReadAccess::Observed,
                PreflightLicense::SelectedReadAccepted,
            ),
            Ok(()) => (PreflightReadAccess::Observed, PreflightLicense::Unobserved),
            Err(Error::Authentication { status, .. }) => (
                PreflightReadAccess::AuthenticationRequired {
                    http_status: *status,
                },
                PreflightLicense::Unobserved,
            ),
            Err(Error::AccessDenied { response, .. }) => (
                PreflightReadAccess::Denied {
                    http_status: response.status(),
                },
                PreflightLicense::Unobserved,
            ),
            Err(Error::LicenseRequired {
                code: 3001,
                response,
                ..
            }) if local_need && identity_verified && response.status() == 200 => (
                PreflightReadAccess::LicenseDenied,
                PreflightLicense::ExplicitlyDenied {
                    http_status: 200,
                    native_code: 3001,
                },
            ),
            Err(_) => (
                PreflightReadAccess::Inconclusive,
                PreflightLicense::Unobserved,
            ),
        };
        Self {
            observed_at: std::time::SystemTime::now(),
            identity_verified,
            permission,
            license,
            issue: result.err(),
        }
    }
}

/// Evidence for one advisory, independent of permission to change the engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AdvisoryStatus {
    /// A documented limitation of the connected baseline.
    StaticRisk,
    /// The selected read directly established this fact.
    Observed,
    /// Applicability or current behavior was not established.
    Unverified,
}

/// A recorded engine limitation or relevant read-only fact.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct KnownUpstreamLimit {
    /// Stable machine-readable identifier.
    pub code: &'static str,
    /// Affected subsystem.
    pub domain: &'static str,
    /// Scope and consequence of the limitation.
    pub summary: &'static str,
    /// Evidence available to this preflight.
    pub status: AdvisoryStatus,
}

fn upstream_limits(instance: &InstanceInfo) -> Vec<KnownUpstreamLimit> {
    use AdvisoryStatus::{StaticRisk, Unverified};
    let baseline = instance.version.version == BASELINE_ENGINE_VERSION;
    let windows = instance.version.os == "windows";
    [
        (
            "provider",
            "upgrade",
            "The v2.33.2 plaintext feed omitted Windows ARM64 packages.",
            true,
        ),
        (
            "windows_directory_mutation_500",
            "directory",
            "On Windows, directory move-with-merge and recursive deletion \
             can return HTTP 500 after moving or deleting children while leaving the directory \
             behind. Inspect the filesystem before deciding how to proceed.",
            windows,
        ),
        (
            "sftp_unverified_host_key",
            "sftp",
            "The SFTP client does not verify the server host key.",
            true,
        ),
        (
            "strict_ldap_starttls",
            "ldap",
            "Strict LDAP StartTLS fails on v2.33.2.",
            true,
        ),
        (
            "config_write_http_200",
            "configuration",
            "HTTP 200 does not prove configuration changes took effect.",
            true,
        ),
        (
            "cdn",
            "network",
            "Background CDN connections may require host firewall restrictions.",
            true,
        ),
    ]
    .into_iter()
    .map(|(code, domain, summary, applies)| KnownUpstreamLimit {
        code,
        domain,
        summary,
        status: if baseline && applies {
            StaticRisk
        } else {
            Unverified
        },
    })
    .collect()
}

/// Operation-specific evidence, kept separate from permission to submit a change.
#[non_exhaustive]
#[must_use]
pub struct OperationPreflightReport {
    /// Recorded risks and any facts explicitly checked by this preflight.
    pub advisories: Vec<KnownUpstreamLimit>,
    /// Relevant family in the static implementation catalog.
    pub capability: Capability,
    /// Connection-time version policy classification.
    pub version: VersionCompatibility,
    /// Previously observed target metadata, recorded scope, and catalog.
    pub static_evidence: CapabilityReport,
    /// Current reads, if the caller selected them.
    pub observation: Option<PreflightObservation>,
    /// Source evidence for an explicitly selected upgrade path.
    pub upgrade_source: Option<UpgradeSourceEvidence>,
    device_id: DeviceId,
}

impl fmt::Debug for OperationPreflightReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperationPreflightReport")
            .field("capability", &self.capability)
            .field("version", &self.version)
            .field("advisories", &self.advisories)
            .field("static_evidence", &self.static_evidence)
            .field("observation", &self.observation)
            .field("upgrade_source", &self.upgrade_source)
            .finish_non_exhaustive()
    }
}

impl OperationPreflightReport {
    /// Borrow the device identifier reported during the original connection.
    ///
    /// A matching live observation checked this identifier again. Establish
    /// the expected identifier out of band when selecting a connection.
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    pub(crate) fn new(
        capability: Capability,
        instance: &InstanceInfo,
        transport: EndpointKind,
        https: bool,
    ) -> Self {
        Self {
            capability,
            version: instance.compatibility,
            advisories: upstream_limits(instance),
            static_evidence: CapabilityReport::build(instance, transport, https),
            observation: None,
            upgrade_source: None,
            device_id: instance.device_id.clone(),
        }
    }
}

fn classify_target(target: &TargetSnapshot) -> TargetValidation {
    let os = match target.controller_os {
        "macos" => "darwin",
        other => other,
    };
    let arch = match target.controller_arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let transport = match os {
        "darwin" | "linux" => target.transport == EndpointKind::UnixSocket,
        "windows" => target.transport == EndpointKind::LoopbackTcp && !target.https,
        _ => false,
    };
    if target.tls_feature
        && target.engine_version == BASELINE_ENGINE_VERSION
        && target.engine_os == os
        && target.engine_arch == arch
        && matches!(arch, "amd64" | "arm64")
        && transport
    {
        TargetValidation::MatchesRecordedCoordinates
    } else {
        TargetValidation::OutsideNativeEvidence
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validation_scope_does_not_promote_unverified_transports_versions_or_remote_pairs() {
        let mut target = TargetSnapshot {
            engine_version: BASELINE_ENGINE_VERSION.to_owned(),
            engine_os: "linux".to_owned(),
            engine_arch: "arm64".to_owned(),
            controller_os: "linux",
            controller_arch: "aarch64",
            transport: EndpointKind::UnixSocket,
            https: false,
            tls_feature: true,
        };
        assert_eq!(
            classify_target(&target),
            TargetValidation::MatchesRecordedCoordinates
        );
        target.tls_feature = false;
        assert_eq!(
            classify_target(&target),
            TargetValidation::OutsideNativeEvidence
        );
        target.tls_feature = true;
        target.transport = EndpointKind::RemoteHttp;
        assert_eq!(
            classify_target(&target),
            TargetValidation::OutsideNativeEvidence
        );
        target.transport = EndpointKind::UnixSocket;
        target.engine_version = "v9.0.0".to_owned();
        assert_eq!(
            classify_target(&target),
            TargetValidation::OutsideNativeEvidence
        );
        target.engine_version = BASELINE_ENGINE_VERSION.to_owned();
        target.controller_os = "macos";
        assert_eq!(
            classify_target(&target),
            TargetValidation::OutsideNativeEvidence
        );
    }
}
