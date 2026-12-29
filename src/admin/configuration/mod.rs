//! Configuration templates and native application state.
mod disk_space;
mod snapshot;
pub use disk_space::{DiskFreeRequirement, DiskSpaceUnit};
use serde::{Deserialize, Serialize};
pub use snapshot::{
    ConfigurationSaveReport, ConfigurationScope, ConfigurationSnapshot, ConfigurationUpdate,
    GuiConfigurationReplacement,
};
use std::{collections::BTreeMap, fmt};

/// Read this template before creating a folder. Changing it leaves existing registrations intact.
///
/// The template may contain an empty ID/path and sharing secrets. Those fields
/// remain in `extra`; actual folder paths are represented by [`crate::TargetPath`]
/// when creating or reading a registered folder. Debug omits template values.
#[derive(Clone, Deserialize, Serialize)]
pub struct FolderDefaults {
    /// Default display label.
    pub label: String,
    /// Default folder pause layer.
    pub paused: bool,
    /// Default periodic rescan interval; zero disables periodic rescanning.
    #[serde(rename = "rescanIntervalS")]
    pub rescan_interval_seconds: u32,
    /// Whether newly registered folders request native filesystem watching.
    #[serde(rename = "fsWatcherEnabled")]
    pub watcher_enabled: bool,
    /// Remaining actual template fields, potentially including secrets.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl FolderDefaults {
    /// Read the actual versioning template, preserving archive location and
    /// inactive/unknown parameters. This does not prove existing archive data.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the versioning configuration contains invalid native fields.
    pub fn versioning_configuration(&self) -> crate::Result<crate::FolderVersioningConfiguration> {
        serde_json::from_value(self.extra.get("versioning").cloned().ok_or(
            crate::Error::InvalidInput {
                reason: "native default versioning configuration is absent",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "FolderDefaults::versioning_configuration",
                    Validate
                ),
            },
        )?)
        .map_err(|_| crate::Error::InvalidInput {
            reason: "native default versioning configuration has an unknown schema",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("FolderDefaults::versioning_configuration", Validate),
        })
    }
    fn decode<T: serde::de::DeserializeOwned>(&self) -> crate::Result<T> {
        let value = serde_json::to_value(self).map_err(|source| crate::Error::EncodingFailed {
            source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
            context: crate::error::context!("FolderDefaults::versioning_configuration", Validate),
        })?;
        serde_json::from_value(value).map_err(|_| crate::Error::InvalidInput {
            reason: "folder template does not match the selected native settings schema",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("FolderDefaults::versioning_configuration", Validate),
        })
    }
    /// Actual complete scan selections in the template; no watcher or scan is started.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the scan configuration contains invalid native fields.
    pub fn scan_configuration(&self) -> crate::Result<crate::FolderScanConfig> {
        self.decode()
    }
    /// Actual pull-order selection for subsequent registrations.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the scheduling configuration contains invalid native fields.
    pub fn scheduling_configuration(&self) -> crate::Result<crate::FolderSchedulingConfig> {
        self.decode()
    }
    /// Actual advanced selections. Missing native fields remain absent.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the advanced configuration contains invalid native fields.
    pub fn advanced_configuration(&self) -> crate::Result<crate::FolderAdvancedConfig> {
        self.decode()
    }
    /// Actual selective-mode selection; not proof of licensed selective transfers.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the selective configuration contains invalid native fields.
    pub fn selective_configuration(&self) -> crate::Result<crate::FolderSelectiveConfig> {
        self.decode()
    }
}
impl fmt::Debug for FolderDefaults {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderDefaults")
            .field("paused", &self.paused)
            .field("rescan_interval_seconds", &self.rescan_interval_seconds)
            .field("watcher_enabled", &self.watcher_enabled)
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// Explicit changes to the creation template; omitted fields are never sent.
#[derive(Clone, Default, Serialize)]
pub struct FolderDefaultsPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    paused: Option<bool>,
    #[serde(flatten)]
    scan: crate::FolderScanPatch,
    #[serde(flatten)]
    advanced: Option<crate::FolderAdvancedPatch>,
    #[serde(rename = "order", skip_serializing_if = "Option::is_none")]
    pull_order: Option<crate::FolderPullOrder>,
    #[serde(rename = "selectiveEnabled", skip_serializing_if = "Option::is_none")]
    selective_enabled: Option<bool>,
}
impl FolderDefaultsPatch {
    /// Change the label inherited by subsequent registrations. An empty native label is valid.
    pub fn label(mut self, value: impl Into<String>) -> Self {
        self.label = Some(value.into());
        self
    }
    /// Change the pause setting inherited by subsequent registrations.
    pub fn paused(mut self, value: bool) -> Self {
        self.paused = Some(value);
        self
    }
    /// Disable periodic rescanning for future folders.
    pub fn clear_rescan_interval(self) -> Self {
        self.rescan_interval_seconds(0)
    }
    /// Set the periodic interval in seconds; zero disables periodic rescanning.
    pub fn rescan_interval_seconds(mut self, value: u32) -> Self {
        self.scan = self.scan.rescan_interval_seconds(value);
        self
    }
    /// Request filesystem watching for subsequent registrations.
    pub fn watcher_enabled(mut self, value: bool) -> Self {
        self.scan = self.scan.watcher(value);
        self
    }
    /// Replace the selected scan fields using the same bounded scan input model
    /// as registered folders. Existing unrelated template fields are retained.
    pub fn scan_configuration(mut self, patch: crate::FolderScanPatch) -> Self {
        self.scan = patch;
        self
    }
    /// Replace the selected advanced fields for subsequent registrations only.
    pub fn advanced_configuration(mut self, patch: crate::FolderAdvancedPatch) -> Self {
        self.advanced = Some(patch);
        self
    }
    /// Select a known native file pull order for subsequent registrations.
    pub fn pull_order(mut self, value: crate::FolderPullOrder) -> Self {
        self.pull_order = Some(value);
        self
    }
    /// Select the future-folder selective-mode flag. Does not acquire a license.
    pub fn selective_enabled(mut self, value: bool) -> Self {
        self.selective_enabled = Some(value);
        self
    }
    pub(super) fn validate_fields(&self) -> crate::Result<()> {
        if let Some(label) = &self.label {
            crate::folders::validate_label(
                label,
                crate::error::context!("FolderDefaultsPatch::validate", Validate),
            )?;
        }
        if matches!(self.pull_order, Some(crate::FolderPullOrder::Unknown(_))) {
            return Err(crate::Error::InvalidInput {
                reason: "unknown folder pull order cannot be submitted",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("FolderDefaultsPatch::validate", Validate),
            });
        }
        if !self.scan.is_empty() {
            self.scan.validate_for_write()?;
        }
        Ok(())
    }
}
impl fmt::Debug for FolderDefaultsPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderDefaultsPatch")
            .field("changes_label", &self.label.is_some())
            .field("paused", &self.paused)
            .field("scan", &self.scan)
            .field("advanced", &self.advanced)
            .field("pull_order", &self.pull_order)
            .field("selective_enabled", &self.selective_enabled)
            .finish()
    }
}

/// Actual section readback after one PATCH. This is not a durability receipt.
#[derive(Clone, Debug)]
pub struct ConfigurationSectionUpdate<T> {
    /// Current actual section, including retained upstream fields.
    pub configuration: T,
    /// Every submitted field equals this readback; application is separate.
    pub requested_fields_match: bool,
}

/// General engine options. Runtime scheduling effects require separate observation.
#[derive(Clone, Deserialize, Serialize)]
pub struct GeneralOptions {
    /// Signed native retention selection for temporary files, in hours.
    #[serde(rename = "keepTemporariesH")]
    pub keep_temporaries_hours: i64,
    /// Configured progress reporting interval, in seconds.
    #[serde(rename = "progressUpdateIntervalS")]
    pub progress_update_interval_seconds: i64,
    /// Signed native folder-concurrency selection; runtime policy is separate.
    #[serde(rename = "maxFolderConcurrency")]
    pub max_folder_concurrency: i64,
    /// Signed native concurrent-dial selection; runtime policy is separate.
    #[serde(rename = "maxDialConcurrent")]
    pub max_dial_concurrent: i64,
    /// Signed native incoming-request budget in KiB, retaining negative and zero policies.
    #[serde(rename = "maxConcurrentIncomingRequestKiB")]
    pub max_concurrent_incoming_request_kib: i64,
    /// Whether the engine requests a lower process priority.
    #[serde(rename = "setLowPriority")]
    pub set_low_priority: bool,
    /// Whether the engine requests sleep prevention during synchronization.
    #[serde(rename = "disableSystemSleepOnSync")]
    pub disable_system_sleep_on_sync: bool,
    /// Configured free-space threshold. Missing or null gives `None`, distinct from zero.
    #[serde(rename = "minHomeDiskFree", skip_serializing_if = "Option::is_none")]
    pub min_home_disk_free: Option<DiskFreeRequirement>,
    /// Temporary-index block setting. Missing or null differs from an explicit zero.
    #[serde(rename = "tempIndexMinBlocks", skip_serializing_if = "Option::is_none")]
    pub temp_index_min_blocks: Option<i64>,
    /// Whether to adopt announced remote names. Missing or null differs from false.
    #[serde(
        rename = "overwriteRemoteDeviceNamesOnConnect",
        skip_serializing_if = "Option::is_none"
    )]
    pub overwrite_remote_device_names_on_connect: Option<bool>,
    /// Configured full-index resend on a native program upgrade.
    #[serde(
        rename = "sendFullIndexOnUpgrade",
        skip_serializing_if = "Option::is_none"
    )]
    pub send_full_index_on_upgrade: Option<bool>,
    /// Signed native IP traffic-class selection; OS and router handling are separate.
    #[serde(rename = "trafficClass", skip_serializing_if = "Option::is_none")]
    pub traffic_class: Option<i64>,
    /// Remaining upstream options; values may be private and are omitted by Debug.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for GeneralOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneralOptions")
            .field("keep_temporaries_hours", &self.keep_temporaries_hours)
            .field(
                "progress_update_interval_seconds",
                &self.progress_update_interval_seconds,
            )
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// Partial general options. Matching readback does not establish a throughput,
/// resource-consumption or operating-system power-management guarantee.
#[derive(Clone, Debug, Default, Serialize)]
pub struct GeneralOptionsPatch {
    #[serde(rename = "keepTemporariesH", skip_serializing_if = "Option::is_none")]
    keep_temporaries_hours: Option<i64>,
    #[serde(
        rename = "progressUpdateIntervalS",
        skip_serializing_if = "Option::is_none"
    )]
    progress_update_interval_seconds: Option<i64>,
    #[serde(
        rename = "maxFolderConcurrency",
        skip_serializing_if = "Option::is_none"
    )]
    max_folder_concurrency: Option<i64>,
    #[serde(rename = "maxDialConcurrent", skip_serializing_if = "Option::is_none")]
    max_dial_concurrent: Option<i64>,
    #[serde(
        rename = "maxConcurrentIncomingRequestKiB",
        skip_serializing_if = "Option::is_none"
    )]
    max_concurrent_incoming_request_kib: Option<i64>,
    #[serde(rename = "setLowPriority", skip_serializing_if = "Option::is_none")]
    set_low_priority: Option<bool>,
    #[serde(
        rename = "disableSystemSleepOnSync",
        skip_serializing_if = "Option::is_none"
    )]
    disable_system_sleep_on_sync: Option<bool>,
    #[serde(rename = "minHomeDiskFree", skip_serializing_if = "Option::is_none")]
    min_home_disk_free: Option<DiskFreeRequirement>,
    #[serde(rename = "tempIndexMinBlocks", skip_serializing_if = "Option::is_none")]
    temp_index_min_blocks: Option<i64>,
    #[serde(
        rename = "overwriteRemoteDeviceNamesOnConnect",
        skip_serializing_if = "Option::is_none"
    )]
    overwrite_remote_device_names_on_connect: Option<bool>,
    #[serde(
        rename = "sendFullIndexOnUpgrade",
        skip_serializing_if = "Option::is_none"
    )]
    send_full_index_on_upgrade: Option<bool>,
    #[serde(rename = "trafficClass", skip_serializing_if = "Option::is_none")]
    traffic_class: Option<i64>,
}
impl GeneralOptionsPatch {
    /// Set the signed native temporary-file retention selection in hours.
    pub fn keep_temporaries_hours(mut self, value: i64) -> Self {
        self.keep_temporaries_hours = Some(value);
        self
    }
    /// Disable progress reports.
    pub fn clear_progress_update_interval(mut self) -> Self {
        self.progress_update_interval_seconds = Some(-1);
        self
    }
    /// Set whole seconds between progress reports.
    pub fn progress_update_interval_seconds(mut self, value: i64) -> Self {
        self.progress_update_interval_seconds = Some(value);
        self
    }
    /// Set signed native folder concurrency; retain negative and zero policies.
    pub fn max_folder_concurrency(mut self, value: i64) -> Self {
        self.max_folder_concurrency = Some(value);
        self
    }
    /// Set signed native dial concurrency; retain negative and zero policies.
    pub fn max_dial_concurrent(mut self, value: i64) -> Self {
        self.max_dial_concurrent = Some(value);
        self
    }
    /// Set the signed native incoming request budget in KiB.
    ///
    /// Negative and zero selections retain their native meanings. Matching
    /// readback does not establish an actual concurrent memory limit.
    pub fn max_concurrent_incoming_request_kib(mut self, value: i64) -> Self {
        self.max_concurrent_incoming_request_kib = Some(value);
        self
    }
    /// Request the engine's low-priority policy.
    pub fn set_low_priority(mut self, value: bool) -> Self {
        self.set_low_priority = Some(value);
        self
    }
    /// Request the engine's sleep-prevention policy during synchronization.
    pub fn disable_system_sleep_on_sync(mut self, value: bool) -> Self {
        self.disable_system_sleep_on_sync = Some(value);
        self
    }
    /// Select the target configuration/index volume's native free-space threshold.
    pub fn min_home_disk_free(mut self, value: DiskFreeRequirement) -> Self {
        self.min_home_disk_free = Some(value);
        self
    }
    /// Set the signed native temporary-file index block selection.
    pub fn temp_index_min_blocks(mut self, value: i64) -> Self {
        self.temp_index_min_blocks = Some(value);
        self
    }
    /// Select the global native remote-name adoption preference.
    pub fn overwrite_remote_device_names_on_connect(mut self, value: bool) -> Self {
        self.overwrite_remote_device_names_on_connect = Some(value);
        self
    }
    /// Select full-index resend after a separately chosen native upgrade.
    pub fn send_full_index_on_upgrade(mut self, value: bool) -> Self {
        self.send_full_index_on_upgrade = Some(value);
        self
    }
    /// Retain the signed native IP traffic-class selection, without an OS guarantee.
    pub fn traffic_class(mut self, value: i64) -> Self {
        self.traffic_class = Some(value);
        self
    }
    pub(super) fn validate_fields(&self) -> crate::Result<()> {
        if self
            .progress_update_interval_seconds
            .is_some_and(|s| s < -1)
        {
            return Err(crate::Error::InvalidInput {
                reason: "progress reporting interval must be -1 or nonnegative seconds",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!("GeneralOptionsPatch::validate", Validate),
            });
        }
        if let Some(requirement) = &self.min_home_disk_free {
            requirement.validate()?;
        }
        Ok(())
    }
}

/// Native configuration application state, separate from disk persistence.
#[derive(Clone, Deserialize)]
pub struct ConfigurationSyncState {
    /// Engine-reported `configInSync`. False can require an explicit restart.
    /// True does not prove that a save has reached stable storage.
    #[serde(rename = "configInSync")]
    pub config_in_sync: bool,
    /// Other upstream status fields. Debug omits their values.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for ConfigurationSyncState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigurationSyncState")
            .field("config_in_sync", &self.config_in_sync)
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}
