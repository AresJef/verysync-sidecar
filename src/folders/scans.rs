//! Folder scan scheduling and strictly relative scan scopes.
use crate::{Error, PathStyle, Result, TargetPath};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt, path::Component};

/// Actual scan settings. Readback alone does not prove a watcher is active.
#[derive(Clone, Deserialize)]
pub struct FolderScanConfig {
    /// Automatic full rescan interval in whole seconds; zero disables it.
    #[serde(rename = "rescanIntervalS")]
    pub rescan_interval_seconds: u32,
    /// Whether filesystem notifications are enabled.
    #[serde(rename = "fsWatcherEnabled")]
    pub watcher_enabled: bool,
    /// Notification coalescing delay in seconds, including fractional seconds.
    #[serde(rename = "fsWatcherDelayS")]
    pub watcher_delay_seconds: f64,
    /// Configured watcher timeout in whole seconds.
    #[serde(rename = "fsWatcherTimeoutS")]
    pub watcher_timeout_seconds: u32,
    /// Scan progress reporting interval; minus one retains the upstream default.
    #[serde(rename = "scanProgressIntervalS")]
    pub progress_interval_seconds: i32,
    /// Whether the initial scan is disabled.
    #[serde(rename = "disableInitialScan")]
    pub disable_initial_scan: bool,
    /// Additional actual fields, potentially including private configuration.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for FolderScanConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderScanConfig")
            .field("rescan_interval_seconds", &self.rescan_interval_seconds)
            .field("watcher_enabled", &self.watcher_enabled)
            .field("watcher_delay_seconds", &self.watcher_delay_seconds)
            .finish_non_exhaustive()
    }
}

/// Partial scan-setting update. Unselected fields are never submitted.
#[derive(Clone, Debug, Default, Serialize)]
pub struct FolderScanPatch {
    #[serde(rename = "rescanIntervalS", skip_serializing_if = "Option::is_none")]
    rescan: Option<u32>,
    #[serde(rename = "fsWatcherEnabled", skip_serializing_if = "Option::is_none")]
    watcher: Option<bool>,
    #[serde(rename = "fsWatcherDelayS", skip_serializing_if = "Option::is_none")]
    delay: Option<f64>,
    #[serde(rename = "fsWatcherTimeoutS", skip_serializing_if = "Option::is_none")]
    timeout: Option<u32>,
    #[serde(
        rename = "scanProgressIntervalS",
        skip_serializing_if = "Option::is_none"
    )]
    progress: Option<ScanProgressInterval>,
    #[serde(rename = "disableInitialScan", skip_serializing_if = "Option::is_none")]
    disable_initial: Option<bool>,
}
impl FolderScanPatch {
    /// Set the periodic scan interval; zero explicitly disables periodic scans.
    pub fn rescan_interval_seconds(mut self, value: u32) -> Self {
        self.rescan = Some(value);
        self
    }
    /// Enable or disable filesystem notifications.
    pub fn watcher(mut self, value: bool) -> Self {
        self.watcher = Some(value);
        self
    }
    /// Set how long to group notifications in seconds. Fractions such as 1.5 are valid.
    pub fn watcher_delay_seconds(mut self, value: f64) -> Self {
        self.delay = Some(value);
        self
    }
    /// Set the watcher timeout in whole seconds, preserving zero as submitted.
    pub fn watcher_timeout_seconds(mut self, value: u32) -> Self {
        self.timeout = Some(value);
        self
    }
    /// Select the scan progress reporting policy.
    pub fn progress_interval_seconds(mut self, value: ScanProgressInterval) -> Self {
        self.progress = Some(value);
        self
    }
    /// Explicitly enable or disable the initial scan.
    pub fn disable_initial_scan(mut self, value: bool) -> Self {
        self.disable_initial = Some(value);
        self
    }
    /// Whether no fields are selected.
    pub fn is_empty(&self) -> bool {
        self.selected_field_count() == 0
    }
    /// Check selected intervals before submitting the scan patch.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid field selection or incompatible values.
    pub fn validate(&self) -> Result<()> {
        if self.is_empty() {
            return Err(Error::InvalidInput {
                reason: "scan patch must contain at least one field",
                issue: crate::InputIssue::Missing,
                context: crate::error::context!("FolderScanPatch::validate", Validate),
            });
        }
        let invalid = |context| Error::InvalidInput {
            reason: "scan interval is outside the supported numeric range",
            issue: crate::InputIssue::OutOfRange,
            context,
        };
        if self.rescan.is_some_and(|x| x > i32::MAX as u32) {
            return Err(invalid(crate::error::context!(
                "FolderScanPatch::validate",
                Validate,
                Some("rescan_interval_seconds")
            )));
        }
        if self
            .delay
            .is_some_and(|x| !(0.0..=f64::from(i32::MAX)).contains(&x))
        {
            return Err(invalid(crate::error::context!(
                "FolderScanPatch::validate",
                Validate,
                Some("watcher_delay_seconds")
            )));
        }
        if self.timeout.is_some_and(|x| x > i32::MAX as u32) {
            return Err(invalid(crate::error::context!(
                "FolderScanPatch::validate",
                Validate,
                Some("watcher_timeout_seconds")
            )));
        }
        if let Some(interval) = self.progress {
            interval.wire()?;
        }
        Ok(())
    }
    pub(crate) fn matches(&self, v: &FolderScanConfig) -> bool {
        self.rescan.is_none_or(|x| x == v.rescan_interval_seconds)
            && self.watcher.is_none_or(|x| x == v.watcher_enabled)
            && self.delay.is_none_or(|x| x == v.watcher_delay_seconds)
            && self.timeout.is_none_or(|x| x == v.watcher_timeout_seconds)
            && self.progress.is_none_or(|x| {
                x.wire()
                    .is_ok_and(|seconds| seconds == v.progress_interval_seconds)
            })
            && self
                .disable_initial
                .is_none_or(|x| x == v.disable_initial_scan)
    }
}
/// Setting readback, with no claim of scan completion or watcher readiness.
#[derive(Clone, Debug)]
pub struct FolderScanUpdate {
    /// Actual settings read after one mutation.
    pub configuration: FolderScanConfig,
    /// Whether all explicitly requested fields match actual readback.
    pub requested_fields_match: bool,
}

pub(crate) fn validate_subpath(path: &TargetPath, style: PathStyle) -> Result<&str> {
    let invalid = || Error::InvalidInput {
        reason:
            "scan subpaths must be nonempty relative target paths without parent or root components",
        issue: crate::InputIssue::Missing,
        context: crate::error::context!("SyncClient::request_scan_subpaths", Validate),
    };
    if path.style() != style {
        return Err(invalid());
    }
    let text = path.to_protocol()?;
    if let Some(native) = path.local_path() {
        if native
            .components()
            .any(|x| !matches!(x, Component::Normal(_)))
        {
            return Err(invalid());
        }
    } else {
        let separator = |c| c == '/' || (style == PathStyle::Windows && c == '\\');
        if text.starts_with(separator)
            || (style == PathStyle::Windows && text.contains(':'))
            || text
                .split(separator)
                .any(|x| x.is_empty() || x == "." || x == "..")
        {
            return Err(invalid());
        }
    }
    Ok(text)
}

impl FolderScanPatch {
    /// Count the explicitly selected fields.
    pub fn selected_field_count(&self) -> usize {
        usize::from(self.rescan.is_some())
            + usize::from(self.watcher.is_some())
            + usize::from(self.delay.is_some())
            + usize::from(self.timeout.is_some())
            + usize::from(self.progress.is_some())
            + usize::from(self.disable_initial.is_some())
    }
    pub(crate) fn validate_for_write(&self) -> crate::Result<()> {
        self.validate()
    }
}

/// The scan progress reporting interval.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum ScanProgressInterval {
    /// Use the native default interval.
    NativeDefault,
    /// Disable scan progress reporting while leaving scanning enabled.
    Disabled,
    /// Select a positive value through i32::MAX.
    Seconds(std::num::NonZeroU32),
}
crate::internal::redact::private_debug!(ScanProgressInterval);
impl Serialize for ScanProgressInterval {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_i32(self.wire().map_err(serde::ser::Error::custom)?)
    }
}

impl ScanProgressInterval {
    pub(crate) fn from_wire(value: i32) -> Result<Self> {
        match value {
            -1 => Ok(Self::NativeDefault),
            0 => Ok(Self::Disabled),
            _ => u32::try_from(value)
                .ok()
                .and_then(std::num::NonZeroU32::new)
                .map(Self::Seconds)
                .ok_or(crate::Error::InvalidInput {
                    reason: "invalid negative native policy value",
                    issue: crate::InputIssue::OutOfRange,
                    context: crate::error::context!(
                        "FolderScanPatch::validate",
                        Validate,
                        Some("progress_interval_seconds")
                    ),
                }),
        }
    }

    pub(crate) fn wire(self) -> crate::Result<i32> {
        match self {
            Self::NativeDefault => Ok(-1),
            Self::Disabled => Ok(0),
            Self::Seconds(n) => i32::try_from(n.get()).map_err(|_| crate::Error::InvalidInput {
                reason: "native selection exceeds signed 32-bit range",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!(
                    "FolderScanPatch::validate",
                    Validate,
                    Some("progress_interval_seconds")
                ),
            }),
        }
    }
}
#[test]
fn native_limit_rejects_unsigned_overflow() {
    assert_eq!(ScanProgressInterval::Disabled.wire().unwrap(), 0);
    assert_eq!(
        ScanProgressInterval::Seconds(std::num::NonZeroU32::MIN)
            .wire()
            .unwrap(),
        1
    );
    assert!(ScanProgressInterval::Seconds(std::num::NonZeroU32::MAX)
        .wire()
        .is_err());
}
