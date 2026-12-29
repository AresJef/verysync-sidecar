//! Native file versioning settings, archive observations and explicit restores.
use crate::{Error, Result, TargetPath};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// Choose how the target archives versions of files changed by peers.
/// A zero cleanout age keeps versions
/// without age-based expiry. Keeping versions applies to future remote changes,
/// not controller edits or a general filesystem snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FolderVersioningPolicy {
    /// Stop creating versions; this does not delete existing archives.
    Disabled,
    /// Keep the most recently archived file, with optional age-based expiry.
    Trashcan {
        /// Whole days before expiry; zero disables age-based expiry.
        cleanout_days: u32,
        /// Positive cleanup interval in whole seconds.
        cleanup_interval_seconds: u32,
    },
    /// Keep an explicit nonzero number of archived versions per path.
    Simple {
        /// Maximum retained versions per file, at least one.
        keep: u32,
        /// Whole days before expiry; zero disables age-based expiry.
        cleanout_days: u32,
        /// Positive cleanup interval in whole seconds.
        cleanup_interval_seconds: u32,
    },
    /// Native staggered retention, with a maximum age measured in seconds.
    Staggered {
        /// Maximum archive age in seconds; zero disables age-based expiry.
        max_age_seconds: u32,
        /// Positive native cleanup interval in whole seconds.
        cleanup_interval_seconds: u32,
    },
    /// Explicitly configure a caller-supplied command executed by the target's
    /// native versioner. The library does not execute it on the controller.
    External {
        /// Exact native command and native placeholder syntax.
        command: ExternalVersioningCommand,
    },
}

/// An explicit native external-versioner command. It can execute a program with
/// the target core's permissions when that core archives a remote change.
/// Parsing, placeholder expansion and exit handling belong to the native core.
#[derive(Clone, Eq, PartialEq)]
pub struct ExternalVersioningCommand(String);
impl ExternalVersioningCommand {
    /// Retain 1–8192 bytes of nonblank command text without control characters.
    /// The SDK does not parse arguments, add quoting or select an executable.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the command is blank or contains a control character. Returns
    /// `LimitExceeded` when input exceeds its size budget.
    pub fn new(command: impl Into<String>) -> Result<Self> {
        let command = command.into();
        if command.len() > 8192 {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::InputBytes,
                limit: 8192,
                context: crate::error::context!(
                    "ExternalVersioningCommand::new",
                    Validate,
                    Some("command")
                ),
            });
        }
        if command.trim().is_empty() || command.chars().any(char::is_control) {
            return Err(crate::Error::invalid_input(
                "external versioner command is blank or contains control characters",
                crate::error::context!("ExternalVersioningCommand::new", Validate, Some("command")),
            ));
        }
        Ok(Self(command))
    }
    /// Explicitly inspect the exact private target command.
    pub fn native_command(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for ExternalVersioningCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExternalVersioningCommand([REDACTED])")
    }
}

/// Explicit archive-location selection for native basic or remote filesystems.
/// Changing location does not migrate, copy or delete existing archived data.
#[derive(Clone)]
pub enum VersionArchiveLocation {
    /// Restore the synchronization folder's native default archive location.
    FolderDefault,
    /// Select a directory in the target's syntax using the native basic backend.
    /// Relative paths and tilde expansion are interpreted by that target.
    BasicDirectory(TargetPath),
    /// Native FTP/SFTP URI, including any explicitly supplied credentials and
    /// selectors. Configuration readback is not proof of successful archival.
    /// This is separate from Local Sync endpoint options. Debug redacts it.
    RemoteUri(ArchiveRemoteUri),
}
impl fmt::Debug for VersionArchiveLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::FolderDefault => "VersionArchiveLocation::FolderDefault",
            Self::BasicDirectory(_) => "VersionArchiveLocation::BasicDirectory([REDACTED])",
            Self::RemoteUri(_) => "VersionArchiveLocation::RemoteUri([REDACTED])",
        })
    }
}
impl VersionArchiveLocation {
    /// Parse an explicit native FTP/SFTP archive URI. This performs no I/O.
    /// Userinfo and native query selectors are private and passed to the core;
    /// their authentication, host verification and effects require independent
    /// native validation. Fragments, missing hosts and other schemes are refused.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the archive URI lacks a valid FTP or SFTP authority.
    /// Returns `LimitExceeded` if the input or encoded URI exceeds 4,096 bytes.
    pub fn remote_uri(uri: impl AsRef<str>) -> Result<Self> {
        ArchiveRemoteUri::parse(uri.as_ref())
            .map(Self::RemoteUri)
            .map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "VersionArchiveLocation::remote_uri",
                        Validate,
                        Some("uri")
                    ),
                )
            })
    }

    pub(crate) fn filesystem_type(&self) -> &str {
        match self {
            Self::RemoteUri(uri) => uri.0.scheme(),
            _ => "basic",
        }
    }

    pub(crate) fn protocol(&self, style: crate::PathStyle) -> Result<&str> {
        match self {
            Self::FolderDefault => Ok(""),
            Self::RemoteUri(uri) => Ok(uri.as_str()),
            Self::BasicDirectory(path) => {
                if path.style() != style {
                    return Err(Error::InvalidInput {
                        reason: "archive path syntax differs from the target",
                        issue: crate::InputIssue::Format,
                        context: crate::ErrorContext::request(
                            "validate version archive location",
                            crate::ErrorStage::Validate,
                        ),
                    });
                }
                let value = path.to_protocol()?;
                if value.len() > crate::internal::limits::MAX_TARGET_PATH_BYTES {
                    return Err(Error::LimitExceeded {
                        resource: crate::LimitResource::PathBytes,
                        limit: crate::internal::limits::MAX_TARGET_PATH_BYTES,
                        context: crate::ErrorContext::request(
                            "validate version archive location",
                            crate::ErrorStage::Validate,
                        ),
                    });
                }
                Ok(value)
            }
        }
    }
}

impl FolderVersioningPolicy {
    pub(crate) fn apply(&self, config: &mut FolderVersioningConfiguration) -> Result<()> {
        let out_of_range = |reason| Error::InvalidInput {
            reason,
            issue: crate::InputIssue::OutOfRange,
            context: crate::ErrorContext::request(
                "validate versioning policy",
                crate::ErrorStage::Validate,
            ),
        };
        let (kind, keep, days, interval) = match self {
            Self::Disabled => ("", None, None, None),
            Self::Trashcan {
                cleanout_days,
                cleanup_interval_seconds,
            } => (
                "trashcan",
                None,
                Some(*cleanout_days),
                Some(*cleanup_interval_seconds),
            ),
            Self::Simple {
                keep,
                cleanout_days,
                cleanup_interval_seconds,
            } => {
                if *keep == 0 || *keep > i32::MAX as u32 {
                    return Err(out_of_range(
                        "version retention count must be between one and i32::MAX",
                    ));
                }
                (
                    "simple",
                    Some(*keep),
                    Some(*cleanout_days),
                    Some(*cleanup_interval_seconds),
                )
            }
            Self::Staggered {
                max_age_seconds,
                cleanup_interval_seconds,
            } => {
                if *max_age_seconds > i32::MAX as u32 {
                    return Err(out_of_range(
                        "staggered maximum age exceeds its explicit integer bound",
                    ));
                }
                ("staggered", None, None, Some(*cleanup_interval_seconds))
            }
            Self::External { .. } => ("external", None, None, None),
        };
        if interval.is_some_and(|s| s == 0 || s > i32::MAX as u32)
            || days.is_some_and(|s| s > i32::MAX as u32)
        {
            return Err(out_of_range(
                "version cleanout/cleanup values exceed their explicit integer bounds",
            ));
        }
        config.kind = kind.to_owned();
        // Native configuration PATCH merges maps. Preserve inactive parameters
        // as well as unknown ones; an empty object does not delete old keys.
        if let Some(keep) = keep {
            config.params.insert("keep".into(), keep.to_string());
        }
        if let Some(days) = days {
            config
                .params
                .insert("cleanoutDays".into(), days.to_string());
        }
        if let Some(interval) = interval {
            config.cleanup_interval_seconds = interval;
        }
        match self {
            Self::Staggered {
                max_age_seconds, ..
            } => {
                config
                    .params
                    .insert("maxAge".into(), max_age_seconds.to_string());
            }
            Self::External { command } => {
                config.params.insert("command".into(), command.0.clone());
            }
            _ => {}
        }
        Ok(())
    }
    pub(crate) fn validate(&self) -> Result<()> {
        let mut empty = FolderVersioningConfiguration {
            kind: String::new(),
            params: BTreeMap::new(),
            cleanup_interval_seconds: 0,
            filesystem_path: String::new(),
            filesystem_type: String::new(),
            extra: BTreeMap::new(),
        };
        self.apply(&mut empty)
    }
}

/// The actual native versioner configuration. Unknown modes, parameters and
/// fields are retained. Paths describe the target and are never opened locally.
#[derive(Clone, Deserialize, Serialize, PartialEq)]
pub struct FolderVersioningConfiguration {
    /// Native kind: empty, simple, trashcan, or another observed value.
    #[serde(rename = "type")]
    pub kind: String,
    /// Native string-valued policy parameters, including unknown ones.
    pub params: BTreeMap<String, String>,
    /// Actual configured cleanup interval in whole seconds.
    #[serde(rename = "cleanupIntervalS")]
    pub cleanup_interval_seconds: u32,
    /// Native archive location; an empty value selects the kernel default.
    #[serde(rename = "fsPath")]
    pub filesystem_path: String,
    /// Actual archive filesystem/backend kind.
    #[serde(rename = "fsType")]
    pub filesystem_type: String,
    /// Unknown native fields, potentially private.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for FolderVersioningConfiguration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderVersioningConfiguration")
            .field("cleanup_interval_seconds", &self.cleanup_interval_seconds)
            .finish_non_exhaustive()
    }
}
/// Fresh configuration readback after one explicit versioning policy change.
#[derive(Clone, Debug)]
pub struct FolderVersioningUpdate {
    /// Actual native configuration, including preserved archive location.
    pub configuration: FolderVersioningConfiguration,
    /// Exact submitted configuration equals the observed configuration.
    pub requested_fields_match: bool,
}

crate::internal::redact::private_debug!(
    VersioningTarget<'_>,
    RestoreFileExpectation,
    VerifiedRestoreSelection<'_>
);

/// The scope whose native versioner settings should change.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum VersioningTarget<'a> {
    /// One already configured folder.
    Folder(&'a crate::FolderId),
    /// The versioning template for future folder registrations.
    FutureFolders,
}

/// Original versioner change and independently observed configuration.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct VersioningChangeReport {
    /// Dispatch and response facts for the optional configuration PATCH.
    pub write: crate::ManagementWriteEvidence,
    /// Original result. An empty successful reply means no change was necessary.
    pub original: Result<Option<crate::ResponseReceipt>>,
    /// Actual settings from the selected scope.
    pub current: Option<FolderVersioningConfiguration>,
    /// Whether the entire expected versioner configuration was observed.
    pub settings_match: Option<bool>,
    /// Why the selected settings could not be independently verified.
    pub observation_error: Option<Error>,
    /// One separately observed total archive inventory for an existing folder.
    pub archive: Option<Result<FolderVersionHistory>>,
}

impl VersioningChangeReport {
    /// Classify configuration only. Inspect the archive observation separately.
    pub fn completion(&self) -> crate::OperationCompletion {
        use crate::OperationCompletion as Completion;
        match self.settings_match {
            Some(true) => Completion::Completed,
            Some(false) => Completion::GoalNotMet,
            None if !self.write.dispatched
                || (self.write.response_complete
                    && matches!(
                        self.original,
                        Err(Error::Authentication { .. } | Error::AccessDenied { .. })
                    )) =>
            {
                Completion::GoalNotMet
            }
            None => Completion::Unconfirmed,
        }
    }
}

/// One archived version. Its native timestamp is retained as an exact selection
/// token. Typed restore preflight compares its RFC3339 instant with the target's
/// clock without converting or rewriting it in the controller's timezone.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchivedFileVersion {
    /// Exact timestamp used to request this version.
    pub version_time: String,
    /// Native original modification timestamp.
    pub mod_time: String,
    /// Archived file size in bytes.
    pub size: u64,
    /// Additional native fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for ArchivedFileVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArchivedFileVersion")
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}
/// A bounded archive listing keyed by untrusted native relative names. Returned
/// paths are data; the SDK does not traverse them or open controller files.
#[derive(Clone)]
pub struct FolderVersionHistory(pub BTreeMap<String, Vec<ArchivedFileVersion>>);
impl<'de> Deserialize<'de> for FolderVersionHistory {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let entries =
            Option::<BTreeMap<String, Vec<ArchivedFileVersion>>>::deserialize(deserializer)?;
        Ok(Self(entries.unwrap_or_default()))
    }
}
impl fmt::Debug for FolderVersionHistory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderVersionHistory")
            .field("paths", &self.0.len())
            .finish_non_exhaustive()
    }
}
/// One exact file and archived timestamp to restore. This can overwrite current
/// data. It does not restore a directory tree or coordinate other peers.
#[derive(Clone)]
pub struct FileVersionRestore {
    pub(crate) path: crate::RelativeSubpath,
    pub(crate) version_time: String,
}
impl FileVersionRestore {
    /// Retain a relative target path and native timestamp. The path is validated
    /// against the connected target before any request is sent. A timestamp
    /// should come directly from an archive listing. Connected restore methods
    /// validate its RFC3339 instant and the target clock before sending the
    /// unchanged token to the kernel.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the selected version timestamp is invalid. Returns
    /// `LimitExceeded` when input exceeds its size budget.
    pub fn new(path: crate::RelativeSubpath, version_time: impl Into<String>) -> Result<Self> {
        let version_time = version_time.into();
        if version_time.len() > 128 {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::InputBytes,
                limit: 128,
                context: crate::error::context!(
                    "FileVersionRestore::new",
                    Validate,
                    Some("version_time")
                ),
            });
        }
        if version_time.is_empty() || version_time.chars().any(char::is_control) {
            return Err(crate::Error::invalid_input(
                "archive timestamp must be nonempty, bounded and free of controls",
                crate::error::context!("FileVersionRestore::new", Validate, Some("version_time")),
            ));
        }
        Ok(Self { path, version_time })
    }
}
impl fmt::Debug for FileVersionRestore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileVersionRestore([REDACTED])")
    }
}
/// The native per-path restore report. An empty map is an acknowledgement,
/// not proof that any file changed or that peers accepted the restored data.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
#[must_use]
pub struct FileVersionRestoreReport(pub BTreeMap<String, Option<String>>);

/// Which native archived version to request for files in a directory scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectoryVersionOrder {
    /// Request the native planner's newest archived version for each path.
    Newest,
    /// Request the native planner's oldest archived version for each path.
    Oldest,
}
/// Expected regular file bytes on the selected instance after restoration.
///
/// The caller obtains these values from trusted archive or backup evidence.
/// Only length and SHA-256 are compared. No controller path is opened.
#[derive(Clone)]
#[non_exhaustive]
pub struct RestoreFileExpectation {
    pub(crate) path: crate::RelativeSubpath,
    pub(crate) bytes: u64,
    pub(crate) sha256: [u8; 32],
}

impl RestoreFileExpectation {
    /// Bind an exact logical path to the expected file length and digest.
    pub fn new(path: crate::RelativeSubpath, bytes: u64, sha256: [u8; 32]) -> Self {
        Self {
            path,
            bytes,
            sha256,
        }
    }
}

/// An exact historical restore and its independently known contents.
#[non_exhaustive]
pub enum VerifiedRestoreSelection<'a> {
    /// Select exact path/timestamp pairs and require one checksum for each.
    Files {
        /// Path and native timestamp for each selected version.
        versions: &'a [FileVersionRestore],
        /// Expected complete file contents for the same paths.
        expected: &'a [RestoreFileExpectation],
    },
    /// Select a native directory planner and cover all inventoried files.
    Directory {
        /// Explicit directory or configured folder root.
        scope: &'a crate::FolderScope,
        /// Version order for the native directory planner.
        order: DirectoryVersionOrder,
        /// Expected complete file contents for the exact inventory below this scope.
        expected: &'a [RestoreFileExpectation],
    },
}

/// Byte-level restoration observations for one selected file.
#[derive(Debug)]
#[non_exhaustive]
pub struct RestoreFileObservation {
    /// Whether the expected bytes were already there before submission.
    pub already_matched: bool,
    /// Whether the latest trusted read matches both expected length and SHA-256.
    pub current_matches: Option<bool>,
    /// Why these bytes could not be checked after the request.
    pub observation_error: Option<Error>,
}

/// The original native restore response and independent reads of selected files.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct VerifiedRestoreReport {
    /// Dispatch and response evidence for the optional native restore.
    pub write: crate::ManagementWriteEvidence,
    /// Initial response. An inner empty value means the selected bytes were already present.
    pub original: Result<Option<FileVersionRestoreReport>>,
    /// One result for each expected file after trusted scope checks, in supplied order.
    pub files: Vec<RestoreFileObservation>,
    /// Why shared scope or timing could not be verified after submission.
    pub observation_error: Option<Error>,
}

impl VerifiedRestoreReport {
    /// Read the original restore evidence and the verified selected file bytes.
    pub fn operation_summary(&self) -> crate::OperationSummary<'_, &[RestoreFileObservation]> {
        use crate::operation_summary::{summarize_management, OperationObservation};
        summarize_management(
            self.write,
            self.completion(),
            OperationObservation::current_if(
                self.files.iter().any(|file| file.current_matches.is_some()),
            ),
            &self.files,
            self.original.as_ref().err(),
            self.observation_error.as_ref().or_else(|| {
                self.files
                    .iter()
                    .find_map(|file| file.observation_error.as_ref())
            }),
        )
    }

    /// Classify only the selected file bytes on this instance.
    pub fn completion(&self) -> crate::OperationCompletion {
        use crate::OperationCompletion as Completion;
        let matched = self
            .files
            .iter()
            .filter(|file| file.current_matches == Some(true))
            .count();
        let native_errors = self.original.as_ref().is_ok_and(|response| {
            response
                .as_ref()
                .is_some_and(|report| report.error_count() != 0)
        });
        if matched != 0 {
            if !native_errors && matched == self.files.len() {
                Completion::Completed
            } else {
                Completion::PartiallyCompleted
            }
        } else if !self.write.dispatched
            || native_errors
            || (self.write.response_complete
                && matches!(
                    self.original,
                    Err(Error::Authentication { .. } | Error::AccessDenied { .. })
                ))
            || (!self.files.is_empty()
                && self
                    .files
                    .iter()
                    .all(|file| file.current_matches == Some(false)))
        {
            Completion::GoalNotMet
        } else {
            Completion::Unconfirmed
        }
    }
}

impl FileVersionRestoreReport {
    /// Number of non-null native errors. Error strings can contain target paths.
    pub fn error_count(&self) -> usize {
        self.0.values().filter(|v| v.is_some()).count()
    }
}
impl fmt::Debug for FileVersionRestoreReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileVersionRestoreReport")
            .field("errors", &self.error_count())
            .finish_non_exhaustive()
    }
}
fn invalid(reason: &'static str) -> Error {
    Error::InvalidInput {
        reason,
        issue: crate::InputIssue::Format,
        context: crate::ErrorContext::request(
            "validate versioning configuration",
            crate::ErrorStage::Validate,
        ),
    }
}

/// The native global file audit-log settings, distinct from folder versioning.
/// The fixed GUI requires Pro entitlement to enable recording.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
pub struct AuditHistorySettings {
    /// Whether recording is actually enabled in the observed configuration.
    #[serde(rename = "folderHistoryEnabled")]
    pub enabled: bool,
    /// Retention ceiling; zero requests the native unlimited setting.
    #[serde(rename = "folderHistoryMaxRecords")]
    pub maximum_records: u32,
}
/// The configured native audit retention, without a claim about actual records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AuditHistoryRetention {
    /// Native configuration has recording turned off.
    Disabled,
    /// Native configuration has a positive record limit.
    Limited(u32),
    /// Native configuration requests no record-count limit.
    Unlimited,
    /// The readback used a limit outside the fixed engine's supported range.
    Unrecognized,
}

impl AuditHistorySettings {
    /// Interpret the native option values without querying, changing, or resetting history.
    pub fn retention(&self) -> AuditHistoryRetention {
        match (self.enabled, self.maximum_records) {
            (false, _) => AuditHistoryRetention::Disabled,
            (true, 0) => AuditHistoryRetention::Unlimited,
            (true, count) if i32::try_from(count).is_ok() => AuditHistoryRetention::Limited(count),
            (true, _) => AuditHistoryRetention::Unrecognized,
        }
    }
}

impl fmt::Display for AuditHistoryRetention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => {
                f.write_str("Audit recording is turned off in the current configuration.")
            }
            Self::Limited(count) => write!(
                f,
                "Audit retention is configured to keep up to {count} records."
            ),
            Self::Unlimited => f.write_str("Audit retention has no configured record-count limit."),
            Self::Unrecognized => {
                f.write_str("The engine reported an unrecognized audit retention limit.")
            }
        }
    }
}

/// Readback after one attempted global audit-log configuration change.
#[derive(Clone, Debug)]
pub struct AuditHistoryUpdate {
    /// Actual settings. An unentitled instance can retain enabled=false.
    pub configuration: AuditHistorySettings,
    /// Submitted enabled/retention values equal actual readback.
    pub requested_fields_match: bool,
}
/// One bounded global audit-log page. Native null and an empty array remain
/// distinguishable. Row schemas require separate licensed validation.
#[derive(Clone, Deserialize)]
pub struct AuditHistoryPage {
    /// Opaque native records; null is not evidence that recording is supported.
    #[serde(rename = "data")]
    pub records: Option<Vec<serde_json::Value>>,
    /// Native reported total before client-side interpretation.
    pub total: u64,
    /// Native page error, if present; errors can contain private data.
    pub error: Option<String>,
    /// Additional native page fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for AuditHistoryPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditHistoryPage")
            .field("total", &self.total)
            .field("records", &self.records.as_ref().map(Vec::len))
            .field("has_error", &self.error.is_some())
            .finish_non_exhaustive()
    }
}

/// What a single audit history reset established on the selected device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AuditHistoryResetOutcome {
    /// The selected history was already empty. No reset was sent.
    AlreadyEmpty,
    /// A later authenticated read confirms the history is currently empty.
    CurrentHistoryEmpty,
    /// The history currently contains records. New activity can create records.
    CurrentHistoryHasRecords,
    /// The SDK stopped before submitting a reset.
    NotSubmitted,
    /// The native endpoint returned a complete refusal.
    Rejected,
    /// The current history could not be verified.
    Unconfirmed,
}

/// The original reset request and separate audit snapshots.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct AuditHistoryResetReport {
    /// Classification of the currently observed history.
    pub outcome: AuditHistoryResetOutcome,
    /// Dispatch and response facts for the optional reset request.
    pub write: crate::ManagementWriteEvidence,
    /// Original request result or preflight error. Empty when no reset was needed.
    pub original: Option<crate::Result<()>>,
    /// The first page selected before dispatch, if available.
    pub before: Option<AuditHistoryPage>,
    /// The first page selected after dispatch, if available.
    pub observed: Option<AuditHistoryPage>,
    /// Reason no trustworthy readback could be obtained.
    pub observation_error: Option<crate::Error>,
}

impl AuditHistoryResetReport {
    /// Summarize the requested empty-history goal.
    pub fn completion(&self) -> crate::OperationCompletion {
        match self.outcome {
            AuditHistoryResetOutcome::AlreadyEmpty
            | AuditHistoryResetOutcome::CurrentHistoryEmpty => {
                crate::OperationCompletion::Completed
            }
            AuditHistoryResetOutcome::Unconfirmed
            | AuditHistoryResetOutcome::CurrentHistoryHasRecords => {
                crate::OperationCompletion::Unconfirmed
            }
            _ => crate::OperationCompletion::GoalNotMet,
        }
    }
}

impl fmt::Display for AuditHistoryResetReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.outcome {
            AuditHistoryResetOutcome::AlreadyEmpty => "The selected device already reports an empty audit history.",
            AuditHistoryResetOutcome::CurrentHistoryEmpty => "The selected device now reports an empty audit history.",
            AuditHistoryResetOutcome::CurrentHistoryHasRecords => "The audit history currently contains records. Review the latest activity before considering another reset.",
            AuditHistoryResetOutcome::NotSubmitted => "The call ended before submitting a request to clear the audit history.",
            AuditHistoryResetOutcome::Rejected => "VerySync declined the audit history reset. Check the selected device's permissions and license.",
            AuditHistoryResetOutcome::Unconfirmed => "The current audit history could not be verified. Check it on the selected device.",
        })?;
        if self.outcome == AuditHistoryResetOutcome::NotSubmitted {
            if let Some(Err(source)) = &self.original {
                write!(f, " {source}")?;
            }
        }
        Ok(())
    }
}

/// A private FTP or SFTP archive destination including native authentication.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct ArchiveRemoteUri(url::Url);
impl ArchiveRemoteUri {
    /// Require an absolute, bounded FTP or SFTP URI without a fragment.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the archive URI is malformed or uses an unsupported scheme.
    /// Returns `LimitExceeded` when input exceeds its size budget.
    pub fn parse(value: &str) -> Result<Self> {
        let context = || crate::error::context!("ArchiveRemoteUri::parse", Validate, Some("value"));
        let invalid = || Error::InvalidInput {
            reason: "expected an FTP or SFTP archive URI with a host and nonzero port",
            issue: crate::InputIssue::Format,
            context: context(),
        };
        let check_size = |size| {
            crate::internal::validate::bounded(
                size,
                crate::internal::limits::MAX_URL_BYTES,
                "archive URI exceeds the byte limit",
            )
            .map_err(|failure| {
                crate::core::bounded_input(
                    failure,
                    crate::LimitResource::UrlBytes,
                    crate::InputIssue::Format,
                    context(),
                )
            })
        };
        check_size(value.len())?;
        let (_, rest) = value.split_once("://").ok_or_else(invalid)?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if value.contains('\\')
            || value.chars().any(|c| c.is_control() || c.is_whitespace())
            || authority.is_empty()
            || authority.ends_with(':')
            || authority.matches('@').count() > 1
        {
            return Err(invalid());
        }
        let uri = url::Url::parse(value).map_err(|_| invalid())?;
        if !matches!(uri.scheme(), "ftp" | "sftp")
            || uri.host_str().is_none()
            || uri.port() == Some(0)
            || uri.fragment().is_some()
        {
            return Err(invalid());
        }
        check_size(uri.as_str().len())?;
        Ok(Self(uri))
    }
    /// Borrow the URI, including private credentials and query parameters.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}
impl std::fmt::Debug for ArchiveRemoteUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ArchiveRemoteUri({})",
            crate::internal::redact::REDACTED_MARKER
        )
    }
}
#[test]
fn archive_remote_uri_guards_destination_and_debug() {
    let value = ArchiveRemoteUri::parse("sftp://example.invalid/archive").unwrap();
    assert_eq!(value.as_str(), "sftp://example.invalid/archive");
    assert_eq!(format!("{value:?}"), "ArchiveRemoteUri([REDACTED])");
    assert!(ArchiveRemoteUri::parse("ftp://example.invalid:0/archive").is_err());
    assert!(ArchiveRemoteUri::parse(&"a".repeat(4097)).is_err());
}

/// Audit retention settings. Disabling recording preserves the explicit ceiling.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct AuditHistoryPolicy(AuditHistorySettings);
crate::internal::redact::private_debug!(AuditHistoryPolicy);
impl AuditHistoryPolicy {
    /// Preserve the record ceiling even when recording is disabled.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the retention settings are outside the supported range.
    pub fn new(enabled: bool, maximum_records: u32) -> Result<Self> {
        if maximum_records > i32::MAX as u32 {
            return Err(Error::InvalidInput {
                reason: "audit retention exceeds signed 32-bit range",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!(
                    "AuditHistoryPolicy::new",
                    Validate,
                    Some("maximum_records")
                ),
            });
        }
        Ok(Self(AuditHistorySettings {
            enabled,
            maximum_records,
        }))
    }
    /// Inspect the selected settings.
    pub fn settings(self) -> AuditHistorySettings {
        self.0
    }
}
#[test]
fn disabled_audit_preserves_the_explicit_ceiling() {
    let settings = AuditHistoryPolicy::new(false, 12).unwrap().settings();
    assert_eq!(settings.retention(), AuditHistoryRetention::Disabled);
    assert_eq!(settings.maximum_records, 12);
    assert!(AuditHistoryPolicy::new(false, u32::MAX).is_err());
    for scheme in ["ftp", "sftp"] {
        let location = VersionArchiveLocation::remote_uri(format!("{scheme}://host/archive"))
            .expect("valid archive");
        assert_eq!(location.filesystem_type(), scheme);
    }
}

impl FolderVersioningConfiguration {
    pub(crate) fn validate_for_target(&self, style: crate::PathStyle) -> Result<()> {
        let path = &self.filesystem_path;
        match self.filesystem_type.as_str() {
            "" | "basic" if path.is_empty() => {}
            "basic" => {
                VersionArchiveLocation::BasicDirectory(TargetPath::remote(style, path)?)
                    .protocol(style)?;
            }
            "ftp" | "sftp" => {
                let location = VersionArchiveLocation::RemoteUri(ArchiveRemoteUri::parse(path)?);
                if location.filesystem_type() != self.filesystem_type {
                    return Err(invalid("archive backend does not match the destination"));
                }
            }
            _ => return Err(invalid("unknown archive backend")),
        }
        let number = |key: &str| {
            self.params
                .get(key)
                .ok_or_else(|| invalid("missing versioning parameter"))?
                .parse::<u32>()
                .map_err(|_| invalid("invalid numeric versioning parameter"))
        };
        let cleanup_interval_seconds = self.cleanup_interval_seconds;
        let policy = match self.kind.as_str() {
            "" => FolderVersioningPolicy::Disabled,
            "simple" => FolderVersioningPolicy::Simple {
                keep: number("keep")?,
                // The native simple template omits cleanoutDays. Validate without
                // inserting a default into the configuration being written.
                cleanout_days: if self.params.contains_key("cleanoutDays") {
                    number("cleanoutDays")?
                } else {
                    0
                },
                cleanup_interval_seconds,
            },
            "trashcan" => FolderVersioningPolicy::Trashcan {
                cleanout_days: number("cleanoutDays")?,
                cleanup_interval_seconds,
            },
            "staggered" => FolderVersioningPolicy::Staggered {
                max_age_seconds: number("maxAge")?,
                cleanup_interval_seconds,
            },
            "external" => FolderVersioningPolicy::External {
                command: ExternalVersioningCommand::new(
                    self.params
                        .get("command")
                        .ok_or_else(|| invalid("missing versioning command"))?,
                )?,
            },
            _ => return Err(invalid("unknown versioning policy")),
        };
        policy.validate()
    }
}

#[test]
fn archive_authentication_preserves_native_credentials_and_redacts_errors() -> Result<()> {
    for value in [
        "ftp://reader:p%40ss@host/archive",
        "sftp://reader:p%40ss@[::1]:22/archive",
        "sftp://reader@host/archive?privateKey=%2Fkey",
    ] {
        let uri = ArchiveRemoteUri::parse(value)?;
        assert_eq!(uri.as_str(), value);
        assert_eq!(format!("{uri:?}"), "ArchiveRemoteUri([REDACTED])");
        assert!(!format!("{:?}", VersionArchiveLocation::RemoteUri(uri)).contains("reader"));
    }
    for suffix in [
        "host:0/",
        "[::1]:000/",
        "host:/",
        "host/#fragment",
        "ho\nst/",
        "other@host/",
    ] {
        let value = format!("ftp://reader:p%40ss@{suffix}");
        let error = ArchiveRemoteUri::parse(&value).unwrap_err();
        let message = format!("{error:?} {error}");
        assert!(!message.contains("reader") && !message.contains("p%40ss"));
    }
    Ok(())
}
