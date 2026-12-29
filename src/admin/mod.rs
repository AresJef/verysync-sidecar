//! Read settings and manage one connected instance.
//!
//! Start with [Client::admin](crate::Client::admin). Read the relevant section
//! before choosing a patch. Creation defaults affect future registrations.
//! For existing entries, edit the folder or device itself.
//!
//! Use [AdminClient::change_preferences] for selected fields. Check the
//! original reply, readback and application state separately. A listener
//! or credential change can require a new trusted connection. Keep the
//! old and proposed access details private until you verify the device.
//!
//! See [configuration](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/configuration.md),
//! [management authentication](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/management-authentication.md),
//! [gui listener](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/gui-listener.md),
//! [core maintenance](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/core-maintenance.md).
pub(crate) mod auxiliary;
pub(crate) mod configuration;
pub(crate) mod diagnostics_preferences;
pub(crate) mod gui_listener;
pub(crate) mod gui_preferences;
pub(crate) mod gui_session;
pub(crate) mod hardware;
pub(crate) mod ldap;
pub(crate) mod licenses;
pub(crate) mod maintenance;
pub(crate) mod management_auth;
pub(crate) mod official_account;
pub(crate) mod preferences;
pub(crate) mod system_preferences;

pub use crate::auxiliary::FolderTemporaryCleanup;
pub use crate::auxiliary::NativeFolderOpenLocation;
pub use crate::auxiliary::NativeFolderOpenReceipt;
pub use crate::auxiliary::NativeGuiMetadata;
pub use crate::auxiliary::NativeHealth;
pub use crate::auxiliary::NativeHealthStatus;
pub use crate::auxiliary::NativeMigrationProgress;
pub use crate::auxiliary::NativePathWriteability;
pub use crate::auxiliary::NativeQrCode;
pub use crate::auxiliary::NativeRandomString;
pub use crate::auxiliary::NativeSystemPaths;
pub use crate::auxiliary::NativeUsageReport;
pub use crate::auxiliary::NativeWallpaperResponse;
pub use crate::auxiliary::NativeWallpaperStatus;
pub use crate::auxiliary::PendingNativeLink;
pub use crate::auxiliary::TargetDirectoryCreation;
pub use crate::auxiliary::TargetDirectoryEntry;
pub use crate::auxiliary::TargetDirectoryLocation;
pub use crate::auxiliary::TargetIpLocation;
pub use crate::auxiliary::TargetPathBrowseOptions;
pub use crate::auxiliary::TargetPathCompletions;
pub use crate::client::GuiListenerRecovery;
pub use crate::configuration::ConfigurationSaveReport;
pub use crate::configuration::ConfigurationScope;
pub use crate::configuration::ConfigurationSectionUpdate;
pub use crate::configuration::ConfigurationSnapshot;
pub use crate::configuration::ConfigurationSyncState;
pub use crate::configuration::ConfigurationUpdate;
pub use crate::configuration::DiskFreeRequirement;
pub use crate::configuration::DiskSpaceUnit;
pub use crate::configuration::FolderDefaults;
pub use crate::configuration::FolderDefaultsPatch;
pub use crate::configuration::GeneralOptions;
pub use crate::configuration::GeneralOptionsPatch;
pub use crate::configuration::GuiConfigurationReplacement;
pub use crate::diagnostics_preferences::CrashReportingPatch;
pub use crate::diagnostics_preferences::DiagnosticsOptions;
pub use crate::gui_listener::GuiListenAddress;
pub use crate::gui_listener::GuiListenerConfig;
pub use crate::gui_listener::GuiListenerPatch;
pub use crate::gui_listener::GuiListenerUpdate;
pub use crate::gui_listener::GuiSocketPermissions;
pub use crate::gui_preferences::GuiPreferences;
pub use crate::gui_preferences::GuiPreferencesPatch;
pub use crate::gui_session::GuiCredentialUpdate;
pub use crate::gui_session::GuiCredentialWorkflowReport;
pub use crate::gui_session::GuiCredentials;
pub use crate::gui_session::GuiLoginError;
pub use crate::gui_session::GuiLoginOptions;
pub use crate::gui_session::GuiLoginPhase;
pub use crate::gui_session::GuiLogoutOutcome;
pub use crate::gui_session::GuiLogoutReceipt;
pub use crate::gui_session::GuiLogoutReport;
pub use crate::gui_session::GuiSession;
pub use crate::hardware::NativeBlockDisk;
pub use crate::hardware::NativeBlockHardware;
pub use crate::hardware::NativeBlockPartition;
pub use crate::hardware::NativeCpuCore;
pub use crate::hardware::NativeCpuHardware;
pub use crate::hardware::NativeCpuPackage;
pub use crate::hardware::NativeMemoryHardware;
pub use crate::hardware::NativeMemoryModule;
pub use crate::hardware::NativeNetworkHardware;
pub use crate::hardware::NativeNetworkInterface;
pub use crate::hardware::NativeNicCapability;
pub use crate::ldap::GuiAuthModeUpdate;
pub use crate::ldap::LdapConfiguration;
pub use crate::ldap::LdapPatch;
pub use crate::ldap::LdapTransport;
pub use crate::licenses::LicenseChange;
pub use crate::licenses::LicenseEntries;
pub use crate::licenses::LicenseExpiry;
pub use crate::licenses::LicenseRecord;
pub use crate::licenses::LicenseRequestKind;
pub use crate::licenses::LicenseStatus;
pub use crate::licenses::LicenseWorkflowReport;
pub use crate::licenses::ProLicenseObservation;
pub use crate::maintenance::CoreDiagnostics;
pub use crate::maintenance::CoreErrorLog;
pub use crate::maintenance::CoreLogChange;
pub use crate::maintenance::CoreLogChangeReport;
pub use crate::maintenance::CoreLogEntry;
pub use crate::maintenance::CoreLogLevel;
pub use crate::maintenance::CoreLogLevelUpdate;
pub use crate::maintenance::CoreLogLevels;
pub use crate::maintenance::CoreLogObservation;
pub use crate::maintenance::CoreLogSnapshot;
pub use crate::maintenance::CoreLogText;
pub use crate::maintenance::CoreMetricsSnapshot;
pub use crate::maintenance::CoreProfile;
pub use crate::maintenance::CoreProfileRequest;
pub use crate::maintenance::CoreSupportBundle;
pub use crate::maintenance::IndexResetAcknowledgement;
pub use crate::maintenance::IndexResetScope;
pub use crate::management_auth::ApiKeyRotation;
pub use crate::management_auth::GuiAuthMode;
pub use crate::management_auth::GuiAuthenticationConfig;
pub use crate::official_account::OfficialAccountChange;
pub use crate::official_account::OfficialAccountCredentials;
pub use crate::official_account::OfficialAccountState;
pub use crate::official_account::OfficialAccountStatus;
pub use crate::official_account::OfficialAccountWorkflowOutcome;
pub use crate::official_account::OfficialAccountWorkflowReport;
pub use crate::preferences::PreferenceChange;
pub use crate::preferences::PreferenceReadback;
pub use crate::preferences::PreferenceReport;
pub use crate::preferences::PreferenceRuntime;
pub use crate::status::SystemPing;
pub use crate::status::SystemStatus;
pub use crate::system_preferences::NativePathSelection;
pub use crate::system_preferences::SystemPreferences;
pub use crate::system_preferences::SystemPreferencesPatch;

pub use diagnostics_preferences::HttpUrl;
pub use gui_listener::{BindPort, ReplacementApiKey};
pub use ldap::HostPort;
pub use preferences::RandomStringLength;
pub use system_preferences::Socks5ProxyAuthority;
/// Device template edits use the same wire fields as registered devices.
pub type DeviceDefaultsPatch = crate::DevicePatch;
crate::internal::redact::private_debug!(AdminClient<'_>);

/// Borrow this handle from [Client::admin](crate::Client::admin).
///
/// Copies share the parent connection and its write lock with other handles
/// and client clones. Coordinate separately with independent connections and
/// external writers. Dropping the handle leaves the engine running.
#[derive(Clone, Copy)]
pub struct AdminClient<'a>(pub(crate) &'a crate::Client);
