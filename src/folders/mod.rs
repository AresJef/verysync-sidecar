//! Register a folder, change its settings or share it with a peer.
//!
//! Start with [`Client::folders`](crate::Client::folders). Read an existing
//! registration with `get`. Use `create` for a new folder or `join` for a
//! [validated sharing key](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/sharing.md).
//! Check the proposed local ID before writing. A remote offer can use another ID.
//!
//! Use `update_and_verify` to compare requested settings with a later read.
//! For a live view, [watch the folder](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/control-observation.md).
//! To check specific files on another device, use `client.sync()` and
//! [verify a delivery batch](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/sync-observation.md).
//! Unregistering removes configuration without requesting file deletion.

pub(crate) mod delivery;
pub(crate) mod folder_options;
pub(crate) mod folder_policies;
pub(crate) mod ignores;
pub(crate) mod invitations;
pub(crate) mod recovery;
pub(crate) mod scans;
pub(crate) mod scheduling;
pub(crate) mod selective;
pub(crate) mod sharing;

use crate::internal::{limits, validate};
use crate::{
    Error, FolderId, LimitResource, ManagementWriteEvidence, OperationCompletion, PathStyle,
    Result, TargetPath,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Inputs for registering a new synchronization folder.
///
/// Unspecified settings come from this instance's upstream folder defaults.
/// The target interprets paths; this controller does not access or expand them.
#[derive(Clone)]
pub struct CreateFolderOptions {
    pub(crate) id: FolderId,
    pub(crate) path: TargetPath,
    pub(crate) label: Option<String>,
    pub(crate) paused: Option<bool>,
    pub(crate) allow_shared_path: bool,
    pub(crate) advanced: Option<crate::FolderAdvancedPatch>,
}
crate::internal::redact::private_debug!(CreateFolderOptions);
impl CreateFolderOptions {
    /// Choose an explicit new ID and target path, retaining other engine defaults.
    pub fn new(id: FolderId, path: TargetPath) -> Self {
        Self {
            id,
            path,
            label: None,
            paused: None,
            allow_shared_path: false,
            advanced: None,
        }
    }
    /// Override the upstream default label.
    pub fn label(mut self, value: impl Into<String>) -> Self {
        self.label = Some(value.into());
        self
    }
    /// Override the upstream default paused setting.
    pub fn paused(mut self, value: bool) -> Self {
        self.paused = Some(value);
        self
    }
    /// Select explicit advanced initial settings while preserving all other
    /// instance defaults. This can choose receive-encrypted on a new folder;
    /// it never changes the shared creation template or an existing registration.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the advanced configuration contains invalid native fields.
    pub fn advanced_configuration(mut self, patch: crate::FolderAdvancedPatch) -> Result<Self> {
        patch.validate().map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!(
                    "CreateFolderOptions::advanced_configuration",
                    Validate,
                    Some("patch")
                ),
            )
        })?;
        self.advanced = Some(patch);
        Ok(self)
    }
    /// Explicitly permit another configured ID with the identical path string.
    ///
    /// The default rejects exact matches. Neither setting detects filesystem
    /// aliases, resolves symlinks, or provides atomicity against external writers.
    pub fn allow_shared_path(mut self, value: bool) -> Self {
        self.allow_shared_path = value;
        self
    }
    /// The explicit requested folder ID, useful when reconciling cancellation.
    pub fn id(&self) -> &FolderId {
        &self.id
    }
}

/// A partial folder update. Unspecified fields are never sent or replaced.
///
/// This initial typed surface changes the display label and folder-level pause
/// setting. It does not change device-level or instance-level state.
#[derive(Clone, Default, Serialize)]
pub struct FolderPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) paused: Option<bool>,
}
crate::internal::redact::private_debug!(FolderPatch);
impl FolderPatch {
    /// Set the display label, including an explicitly empty label.
    pub fn label(mut self, value: impl Into<String>) -> Self {
        self.label = Some(value.into());
        self
    }
    /// Request this folder's pause setting without changing other pause layers.
    pub fn paused(mut self, value: bool) -> Self {
        self.paused = Some(value);
        self
    }
    /// Whether no fields are selected.
    pub fn is_empty(&self) -> bool {
        self.selected_field_count() == 0
    }
    pub(crate) fn matches(&self, config: &FolderConfig) -> bool {
        self.label
            .as_ref()
            .is_none_or(|label| label == &config.label)
            && self.paused.is_none_or(|paused| paused == config.paused)
    }
}

/// Configuration observed after one PATCH, separate from runtime activity.
#[derive(Clone, Debug)]
pub struct FolderUpdate {
    /// The actual configuration read back after the modifying request.
    pub configuration: FolderConfig,
    /// Whether every requested field equals the readback at this instant.
    ///
    /// False can mean pending application or another writer's change. True
    /// confirms configuration only, not that transfers stopped or completed.
    pub requested_fields_match: bool,
}

/// What the SDK can establish about the requested folder fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum FolderConfigurationOutcome {
    /// The selected fields already matched before a modification.
    AlreadyMatched,
    /// A later read of the selected folder reports all the requested values.
    CurrentMatches,
    /// The correct folder was read and at least one requested value differs.
    CurrentDiffers,
    /// The operation ended before submitting its change.
    NotSubmitted,
    /// The endpoint returned a complete authentication or permission refusal.
    Rejected,
    /// No trustworthy read of the current fields is available.
    Unconfirmed,
}

/// A finite observation of the folder's reported activity.
pub struct FolderRuntimeObservation {
    /// The state the caller asked to observe.
    pub expected: FolderState,
    /// The expected state was observed for this folder.
    pub expected_state_observed: bool,
    /// Last authenticated snapshot, if one was available.
    pub last_snapshot: Option<FolderStatus>,
    /// A read error, cancellation or deadline that ended the observation.
    pub source: Option<Error>,
}

impl fmt::Debug for FolderRuntimeObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderRuntimeObservation")
            .field("expected_state_observed", &self.expected_state_observed)
            .field("has_snapshot", &self.last_snapshot.is_some())
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

/// The original folder write and the current configuration observed afterward.
#[non_exhaustive]
#[must_use]
pub struct FolderConfigurationReport {
    /// Confirmation status of the requested fields.
    pub outcome: FolderConfigurationOutcome,
    /// Request and response facts, independent of the field readback.
    pub write: ManagementWriteEvidence,
    /// Original request result or preflight error. Empty for an already matching target.
    pub original: Option<Result<()>>,
    /// The same selected folder's current configuration, if it could be checked.
    pub observed: Option<FolderConfig>,
    /// Failure to establish a trustworthy current configuration.
    pub observation_error: Option<Error>,
    /// Present when a runtime state was requested and the configuration matched.
    /// Check `expected_state_observed` before relying on the last snapshot.
    pub runtime: Option<FolderRuntimeObservation>,
}

impl FolderConfigurationReport {
    /// Read the original folder request and the current configuration separately.
    pub fn operation_summary(&self) -> crate::OperationSummary<'_, FolderConfigurationOutcome> {
        use crate::operation_summary::{summarize_management, OperationObservation};
        summarize_management(
            self.write,
            self.completion(),
            OperationObservation::current_if(self.observed.is_some()),
            self.outcome,
            self.original
                .as_ref()
                .and_then(|reply| reply.as_ref().err()),
            self.observation_error.as_ref().or_else(|| {
                self.runtime
                    .as_ref()
                    .and_then(|runtime| runtime.source.as_ref())
            }),
        )
    }

    /// Summarize both the configured fields and an optional activity goal.
    pub fn completion(&self) -> OperationCompletion {
        match self.outcome {
            FolderConfigurationOutcome::AlreadyMatched
            | FolderConfigurationOutcome::CurrentMatches => {
                if self
                    .runtime
                    .as_ref()
                    .is_some_and(|runtime| !runtime.expected_state_observed)
                {
                    OperationCompletion::PartiallyCompleted
                } else {
                    OperationCompletion::Completed
                }
            }
            FolderConfigurationOutcome::Unconfirmed => OperationCompletion::Unconfirmed,
            _ => OperationCompletion::GoalNotMet,
        }
    }
}

impl fmt::Debug for FolderConfigurationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderConfigurationReport")
            .field("outcome", &self.outcome)
            .field("write", &self.write)
            .field("original", &self.original)
            .field("configuration_observed", &self.observed.is_some())
            .field("observation_error", &self.observation_error)
            .field("runtime", &self.runtime)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for FolderConfigurationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let configuration = match self.outcome {
            FolderConfigurationOutcome::AlreadyMatched => "The selected folder settings already match.",
            FolderConfigurationOutcome::CurrentMatches => "The selected folder currently reports the requested settings.",
            FolderConfigurationOutcome::CurrentDiffers => "The selected folder currently reports different settings. Review them before making another change.",
            FolderConfigurationOutcome::NotSubmitted => "The call ended before submitting a folder change.",
            FolderConfigurationOutcome::Rejected => "VerySync declined the folder change. Check the credentials and management permissions.",
            FolderConfigurationOutcome::Unconfirmed => "The current folder settings could not be verified. Check the selected folder before sending another change.",
        };
        f.write_str(configuration)?;
        if self.outcome == FolderConfigurationOutcome::NotSubmitted {
            if let Some(Err(source)) = &self.original {
                write!(f, " {source}")?;
            }
        }
        if let Some(runtime) = &self.runtime {
            f.write_str(if runtime.expected_state_observed {
                " The engine reported the requested activity state."
            } else {
                " The requested activity state was not confirmed."
            })?;
        }
        Ok(())
    }
}

/// Readback after unregistering a folder without requesting file deletion.
#[derive(Clone, Debug)]
pub struct FolderRemoval {
    /// The configuration observed immediately before the DELETE request.
    pub previous_configuration: FolderConfig,
    /// Whether the ID is absent from the subsequent configuration snapshot.
    ///
    /// False can indicate pending application or an independent writer. This
    /// observes configuration only; the library never inspects/deletes paths.
    pub configuration_absent: bool,
}

/// The result of removing a registration from the selected engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum FolderUnregistrationOutcome {
    /// The selected ID was already absent. No DELETE was sent.
    AlreadyAbsent,
    /// A later authenticated configuration snapshot confirms the ID is absent.
    Absent,
    /// A registration with this ID remains or has appeared again.
    RegistrationPresent,
    /// The operation ended before submitting a change.
    NotSubmitted,
    /// The engine returned a complete authentication or permission refusal.
    Rejected,
    /// The current registration could not be determined.
    Unconfirmed,
}

/// Evidence about the registration and its original configuration request.
/// File retention requires a separate observation on the device.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct FolderUnregistrationReport {
    /// What the SDK can confirm about the selected registration.
    pub outcome: FolderUnregistrationOutcome,
    /// Boundary of the single optional configuration DELETE.
    pub write: ManagementWriteEvidence,
    /// Original request result or preflight error. Empty for an already absent ID.
    pub original: Option<Result<()>>,
    /// Configuration of the registration immediately before the request.
    pub previous: Option<FolderConfig>,
    /// Configuration with this ID after the request, when it is present.
    pub current: Option<FolderConfig>,
    /// Reason a readback could not establish the current registration.
    pub observation_error: Option<Error>,
}

impl FolderUnregistrationReport {
    /// Read the deletion evidence and the current registration. Confirm files separately.
    pub fn operation_summary(&self) -> crate::OperationSummary<'_, FolderUnregistrationOutcome> {
        use crate::operation_summary::{summarize_management, OperationObservation};
        summarize_management(
            self.write,
            self.completion(),
            OperationObservation::current_if(matches!(
                self.outcome,
                FolderUnregistrationOutcome::AlreadyAbsent
                    | FolderUnregistrationOutcome::Absent
                    | FolderUnregistrationOutcome::RegistrationPresent
            )),
            self.outcome,
            self.original
                .as_ref()
                .and_then(|reply| reply.as_ref().err()),
            self.observation_error.as_ref(),
        )
    }

    /// Summarize the configuration operation.
    pub fn completion(&self) -> OperationCompletion {
        match self.outcome {
            FolderUnregistrationOutcome::AlreadyAbsent | FolderUnregistrationOutcome::Absent => {
                OperationCompletion::Completed
            }
            FolderUnregistrationOutcome::Unconfirmed => OperationCompletion::Unconfirmed,
            _ => OperationCompletion::GoalNotMet,
        }
    }
}

impl fmt::Display for FolderUnregistrationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let result = match self.outcome {
            FolderUnregistrationOutcome::AlreadyAbsent => "The folder was already absent from the selected device's configuration.",
            FolderUnregistrationOutcome::Absent => "The folder is absent from the selected device's configuration.",
            FolderUnregistrationOutcome::RegistrationPresent => "The selected device still reports a folder with this ID. Check its current configuration before removing it.",
            FolderUnregistrationOutcome::NotSubmitted => "The call ended before sending a request to unregister the folder.",
            FolderUnregistrationOutcome::Rejected => "VerySync declined to unregister the folder. Check the credentials and management permissions.",
            FolderUnregistrationOutcome::Unconfirmed => "The current folder registration could not be verified. Check the folder list on the selected device.",
        };
        f.write_str(result)?;
        if self.outcome == FolderUnregistrationOutcome::NotSubmitted {
            if let Some(Err(source)) = &self.original {
                write!(f, " {source}")?;
            }
        }
        f.write_str(" File contents were not checked.")
    }
}

/// Current configuration of one folder, not a directory/transfer readiness receipt.
///
/// Paths returned by the target retain its syntax. Unknown fields can include
/// sharing credentials and must be inspected explicitly; Debug omits their values.
#[derive(Clone)]
pub struct FolderConfig {
    /// Configured upstream identifier.
    pub id: FolderId,
    /// Configured display label.
    pub label: String,
    /// Target-reported path, represented with that target's syntax.
    pub path: TargetPath,
    /// Configured pause setting.
    pub paused: bool,
    /// Other upstream configuration fields, retained without replacing defaults.
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for FolderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderConfig")
            .field("id", &self.id)
            .field("label", &crate::internal::redact::REDACTED_MARKER)
            .field("path", &self.path)
            .field("paused", &self.paused)
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

impl FolderConfig {
    /// Decode actual advanced selections, retaining absence and hiding private
    /// upstream fields from Debug. This does not perform another request.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the advanced configuration contains invalid native fields.
    pub fn advanced_configuration(&self) -> Result<crate::FolderAdvancedConfig> {
        crate::FolderAdvancedConfig::deserialize(serde::de::value::MapDeserializer::<
            _,
            serde_json::Error,
        >::new(
            self.extra.iter().map(|(key, value)| (key.as_str(), value)),
        ))
        .map_err(|_| crate::Error::InvalidInput {
            reason: "advanced folder configuration does not match its native schema",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("FolderConfig::advanced_configuration", Validate),
        })
    }
}

#[derive(Deserialize)]
pub(crate) struct WireFolderIndex {
    pub(crate) folders: Vec<WireFolder>,
}
#[derive(Deserialize)]
pub(crate) struct WireFolder {
    pub(crate) id: FolderId,
    label: String,
    path: String,
    paused: bool,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}
impl WireFolder {
    pub(crate) fn into_response_config(
        self,
        style: PathStyle,
        operation: &'static str,
    ) -> Result<FolderConfig> {
        self.into_config(style).map_err(|_| Error::InvalidResponse {
            operation,
            response: None,
            issue: crate::ResponseIssue::Decode,
            source: None,
            context: crate::ErrorContext::request(operation, crate::ErrorStage::Receive),
        })
    }

    pub(crate) fn into_config(self, style: PathStyle) -> Result<FolderConfig> {
        Ok(FolderConfig {
            id: self.id,
            label: self.label,
            path: TargetPath::remote(style, self.path)?,
            paused: self.paused,
            extra: self.extra,
        })
    }
}

pub use crate::delivery::DeliveryBatch;
pub use crate::delivery::DeliveryEvidence;
pub use crate::delivery::DeliveryEvidenceSource;
pub use crate::delivery::DeliveryFile;
pub use crate::delivery::DeliveryFileOutcome;
pub use crate::delivery::DeliveryFileReport;
pub use crate::delivery::DeliveryReceipt;
pub use crate::delivery::DeliveryRecipientReport;
pub use crate::delivery::DeliveryReport;
pub use crate::delivery::DeliveryScanReport;
pub use crate::delivery::DeliveryVerification;
pub use crate::folder_options::FolderAdvancedConfig;
pub use crate::folder_options::FolderAdvancedPatch;
pub use crate::folder_policies::BlockPullOrder;
pub use crate::folder_policies::CopyRangeMethod;
pub use crate::folder_policies::ExtendedAttributeFilter;
pub use crate::folder_policies::ExtendedAttributeRule;
pub use crate::folder_policies::FolderType;
pub use crate::ignores::IgnoreChange;
pub use crate::ignores::IgnoreDefaults;
pub use crate::ignores::IgnorePatterns;
pub use crate::ignores::IgnoreReadback;
pub use crate::ignores::IgnoreSnapshot;
pub use crate::ignores::IgnoreUpdate;
pub use crate::ignores::IgnoreWorkflowReport;
pub use crate::invitations::DeviceIgnoreUpdate;
pub use crate::invitations::FolderIntroductionChange;

pub use crate::invitations::FolderIntroductionReadStage;
pub use crate::invitations::FolderIntroductionReport;
pub use crate::invitations::FolderPeerChange;
pub use crate::invitations::FolderPeerEncryptionUpdate;
pub use crate::invitations::FolderPeerUpdate;
pub use crate::invitations::FolderPeerWorkflowReport;
pub use crate::invitations::IgnoredDevice;
pub use crate::invitations::IgnoredFolder;
pub use crate::invitations::IgnoredFolderUpdate;
pub use crate::invitations::PendingDeviceInfo;
pub use crate::invitations::PendingDismissal;
pub use crate::invitations::PendingFolderOffer;
pub use crate::invitations::PendingFolderOffers;
pub use crate::recovery::FolderRecovery;
pub use crate::recovery::FolderRecoveryReport;
pub use crate::recovery::MarkerRepairReport;
pub use crate::recovery::MarkerRepairResult;
pub use crate::recovery::RecoveredFile;
pub use crate::recovery::RecoveryReadback;
pub use crate::scans::FolderScanConfig;
pub use crate::scans::FolderScanPatch;
pub use crate::scans::FolderScanUpdate;
pub use crate::scheduling::BandwidthPatch;
pub use crate::scheduling::FilePriorityReport;
pub use crate::scheduling::FilePriorityState;
pub use crate::scheduling::FolderPullOrder;
pub use crate::scheduling::FolderSchedulingConfig;
pub use crate::scheduling::FolderSchedulingUpdate;
pub use crate::scheduling::GlobalBandwidthConfig;
pub use crate::selective::FolderSelectiveConfig;
pub use crate::selective::FolderSelectiveUpdate;
pub use crate::selective::SelectiveAcknowledgement;
pub use crate::selective::SelectiveAction;
pub use crate::selective::SelectiveBrowseOptions;
pub use crate::selective::SelectiveEntry;
pub use crate::selective::SelectiveMatch;
pub use crate::selective::SelectivePathOutcome;
pub use crate::selective::SelectivePathReport;

pub use crate::selective::SelectiveSearchOptions;
pub use crate::selective::SelectiveSearchPage;
pub use crate::selective::SelectiveTree;
pub use crate::sharing::GeneratedShare;
pub use crate::sharing::JoinFolderOptions;
pub use crate::sharing::JoinFolderResult;
pub use crate::sharing::JoinPeerObservation;
pub use crate::sharing::ShareKey;
pub use crate::sharing::SharePermission;
pub use crate::sharing::ValidatedShare;
pub use crate::status::FolderState;
pub use crate::status::FolderStatus;
pub use folder_options::ConflictCopyLimit;
pub use invitations::{EncryptionPassword, FolderPeerEncryption};
pub use scans::ScanProgressInterval;

crate::internal::redact::private_debug!(FoldersClient<'_>);

/// Borrow `client.folders()` to manage folder registrations.
///
/// Copies borrow the same client and share its authenticated connection and
/// write lock with client clones. Coordinate writes from independent clients separately.
#[derive(Clone, Copy)]
pub struct FoldersClient<'a>(pub(crate) &'a crate::Client);

pub use crate::control_observation::{
    FolderObservationGroup, FolderObservationGroupOptions, FolderObservationStart,
    SharedFolderObservation, SharedFolderRefresh, SharedFolderResyncOutcome, SharedFolderSnapshot,
};

impl CreateFolderOptions {
    /// Count the explicitly selected fields.
    pub fn selected_field_count(&self) -> usize {
        usize::from(self.label.is_some())
            + usize::from(self.paused.is_some())
            + self
                .advanced
                .as_ref()
                .map_or(0, |patch| patch.selected_field_count())
            + usize::from(self.allow_shared_path)
    }
    /// Whether no fields are selected.
    pub fn is_empty(&self) -> bool {
        self.selected_field_count() == 0
    }
    /// Explicitly clear the display label.
    pub fn clear_label(self) -> Self {
        self.label("")
    }
}

impl FolderPatch {
    /// Count the explicitly selected fields.
    pub fn selected_field_count(&self) -> usize {
        usize::from(self.label.is_some()) + usize::from(self.paused.is_some())
    }
    /// Explicitly clear the display label.
    pub fn clear_label(self) -> Self {
        self.label("")
    }
    /// Validate all selected fields before writing.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid field selection or incompatible values.
    pub fn validate(&self) -> Result<()> {
        if self.is_empty() {
            return Err(Error::InvalidInput {
                reason: "select at least one folder field",
                issue: crate::InputIssue::Missing,
                context: crate::error::context!("FolderPatch::validate", Validate),
            });
        }
        if let Some(label) = &self.label {
            validate_label(
                label,
                crate::error::context!("FolderPatch::validate", Validate, Some("label")),
            )?;
        }
        Ok(())
    }
    pub(crate) fn validate_for_write(&self) -> Result<()> {
        self.validate()
    }
}

/// A historical dot identifier for explicit legacy operations.
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct LegacyDotFolderId(String);
impl LegacyDotFolderId {
    /// Accept only the historical identifiers `.` and `..`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the identifier does not satisfy the legacy dot-folder syntax.
    /// Returns `LimitExceeded` when input exceeds its size budget.
    pub fn parse(value: &str) -> Result<Self> {
        let context = crate::error::context!("LegacyDotFolderId::parse", Validate, Some("value"));
        if value.len() > limits::MAX_FOLDER_ID_BYTES {
            return Err(Error::LimitExceeded {
                resource: LimitResource::IdentifierBytes,
                limit: limits::MAX_FOLDER_ID_BYTES,
                context,
            });
        }
        if !validate::is_legacy_dot_folder_id(value) {
            return Err(Error::InvalidInput {
                reason: "expected a historical dot identifier",
                issue: crate::InputIssue::Format,
                context,
            });
        }
        Ok(Self(value.to_owned()))
    }
    /// Borrow the historical identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl std::fmt::Debug for LegacyDotFolderId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "LegacyDotFolderId({})",
            crate::internal::redact::REDACTED_MARKER
        )
    }
}
/// Select the entire folder or one logical subpath.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum FolderScope {
    /// Select the whole folder.
    Root,
    /// Select a relative path beneath the folder.
    Subpath(crate::RelativeSubpath),
}
impl FolderScope {
    /// Encode the folder root as an empty logical path.
    pub fn logical(&self) -> &str {
        match self {
            Self::Root => "",
            Self::Subpath(path) => path.as_str(),
        }
    }
    /// Encode the root as a dot for version directory requests.
    pub fn version_directory(&self) -> &str {
        match self {
            Self::Root => ".",
            Self::Subpath(path) => path.as_str(),
        }
    }
    /// Borrow a specific subpath, rejecting the folder root.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the scope is the root and the operation needs an exact subpath.
    pub fn exact(&self) -> Result<&str> {
        match self {
            Self::Root => Err(Error::InvalidInput {
                reason: "an exact conflict requires a subpath",
                issue: crate::InputIssue::Forbidden,
                context: crate::error::context!("FolderScope::exact", Validate, None),
            }),
            Self::Subpath(path) => Ok(path.as_str()),
        }
    }
}
#[test]
fn legacy_identifiers_and_scopes_have_separate_encodings() -> Result<()> {
    for id in [".", ".."] {
        let legacy = LegacyDotFolderId::parse(id)?;
        assert_eq!(legacy.as_str(), id);
        assert_eq!(format!("{legacy:?}"), "LegacyDotFolderId([REDACTED])");
        assert!(crate::internal::validate::folder_id_write(id).is_err());
    }
    for id in ["", "a.b", "...", " ./"] {
        assert!(LegacyDotFolderId::parse(id).is_err());
    }
    assert_eq!(FolderScope::Root.logical(), "");
    assert_eq!(FolderScope::Root.version_directory(), ".");
    assert!(FolderScope::Root.exact().is_err());
    assert_eq!(
        FolderScope::Subpath(crate::core::RelativeSubpath::parse("a/b")?).exact()?,
        "a/b"
    );
    Ok(())
}

fn invalid_folder(reason: &'static str) -> Error {
    Error::InvalidInput {
        reason,
        issue: crate::InputIssue::Format,
        context: crate::ErrorContext::request(
            "validate folder registration",
            crate::ErrorStage::Validate,
        ),
    }
}
fn folder_error(resource: LimitResource) -> impl FnOnce(validate::ValidationFailure) -> Error {
    move |failure| {
        crate::core::bounded_input(
            failure,
            resource,
            crate::InputIssue::Format,
            crate::ErrorContext::request(
                "validate folder registration",
                crate::ErrorStage::Validate,
            ),
        )
    }
}

pub(crate) fn validate_write_id(id: &FolderId, context: crate::ErrorContext) -> Result<()> {
    validate::folder_id_write(id.as_str()).map_err(|failure| {
        crate::core::bounded_input(
            failure,
            LimitResource::IdentifierBytes,
            crate::InputIssue::Format,
            context,
        )
    })
}

pub(crate) fn validate_label(label: &str, context: crate::ErrorContext) -> Result<()> {
    if let Err(failure) = validate::patch_text(label) {
        return Err(crate::core::bounded_input(
            failure,
            LimitResource::InputBytes,
            crate::InputIssue::Format,
            context,
        ));
    }
    if label.contains('\0') {
        return Err(Error::invalid_input("folder label contains NUL", context));
    }
    Ok(())
}

fn validate_registration(
    id: &FolderId,
    path: &TargetPath,
    label: Option<&str>,
    style: PathStyle,
) -> Result<()> {
    validate_write_id(
        id,
        crate::ErrorContext::request("validate folder registration", crate::ErrorStage::Validate)
            .detail(Some("id"), None),
    )?;
    if path.style() != style {
        return Err(Error::InvalidInput {
            reason: "folder path syntax differs from the target",
            issue: crate::InputIssue::Format,
            context: crate::ErrorContext::request(
                "validate folder registration",
                crate::ErrorStage::Validate,
            ),
        });
    }
    validate::bounded(
        path.to_protocol()?.len(),
        crate::internal::limits::MAX_TARGET_PATH_BYTES,
        "folder path exceeds its byte limit",
    )
    .map_err(folder_error(LimitResource::PathBytes))?;
    if let Some(label) = label {
        validate_label(
            label,
            crate::ErrorContext::request(
                "validate folder registration",
                crate::ErrorStage::Validate,
            ),
        )?;
    }
    Ok(())
}

pub(crate) fn validate_merged_registration(
    id: &FolderId,
    path: &TargetPath,
    body: &serde_json::Value,
    style: PathStyle,
) -> Result<()> {
    let wire = WireFolder::deserialize(body)
        .map_err(|_| invalid_folder("invalid merged folder template"))?;
    let folder = wire.into_config(style)?;
    if &folder.id != id || folder.path.to_protocol()? != path.to_protocol()? {
        return Err(invalid_folder(
            "merged folder identity or path differs from the request",
        ));
    }
    folder.validate_for_write(style)
}

impl CreateFolderOptions {
    // Both clients call this after applying overrides, before submitting the POST.
    pub(crate) fn validate_merged(&self, body: &serde_json::Value, style: PathStyle) -> Result<()> {
        validate_merged_registration(&self.id, &self.path, body, style)
    }
    pub(crate) fn validate_for_target(&self, style: PathStyle) -> Result<()> {
        validate_registration(&self.id, &self.path, self.label.as_deref(), style)?;
        if let Some(patch) = &self.advanced {
            patch.validate_for_write()?;
        }
        Ok(())
    }
}

// Only the selected, locked snapshot may supply unmodeled native fields.
/// Desired configuration based on one validated folder snapshot.
#[derive(Clone)]
pub struct FolderReplacement {
    snapshot: FolderConfig,
    advanced: Option<crate::FolderAdvancedPatch>,
}
impl std::fmt::Debug for FolderReplacement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FolderReplacement({})",
            crate::internal::redact::REDACTED_MARKER
        )
    }
}
impl FolderReplacement {
    /// Check the snapshot before copying its native fields.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for settings that cannot be written to the selected
    /// target and `LimitExceeded` for oversized input. Caller-editable raw JSON
    /// allows 64 items per array and 1,024 bytes per text field. A typed
    /// `FolderAdvancedPatch::extended_attribute_filter` overlay allows up to
    /// 512 rules with patterns of up to 4,096 bytes each.
    pub fn from_snapshot(snapshot: &FolderConfig) -> Result<Self> {
        // The flattened snapshot is caller-editable JSON. Keep its raw field
        // budget separate from an explicitly selected typed filter overlay.
        if let Some(filter) = snapshot.extra.get("xattrFilter") {
            crate::admin::preferences::validate_patch(filter).map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "FolderReplacement::from_snapshot",
                        Validate,
                        Some("snapshot")
                    ),
                )
            })?;
        }
        snapshot
            .validate_for_write(snapshot.path.style())
            .map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "FolderReplacement::from_snapshot",
                        Validate,
                        Some("snapshot")
                    ),
                )
            })?;
        Ok(Self {
            snapshot: snapshot.clone(),
            advanced: None,
        })
    }
    /// Select the advanced settings to apply during projection.
    pub fn advanced(mut self, patch: crate::FolderAdvancedPatch) -> Self {
        self.advanced = Some(patch);
        self
    }
    /// Borrow the selected folder identity.
    pub fn id(&self) -> &FolderId {
        &self.snapshot.id
    }
    /// Project onto a fresh snapshot with matching identity and native fields.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the snapshot cannot be written or the replacement does not match
    /// the target folder.
    pub fn for_target(&self, current: &FolderConfig, style: PathStyle) -> Result<FolderConfig> {
        self.project(current, style)
            .map(std::borrow::Cow::into_owned)
    }

    pub(crate) fn project(
        &self,
        current: &FolderConfig,
        style: PathStyle,
    ) -> Result<std::borrow::Cow<'_, FolderConfig>> {
        let invalid_patch = |error| {
            crate::core::validation_at(
                error,
                crate::error::context!("FolderReplacement::for_target", Validate, None),
            )
        };
        let invalid_current = |error| {
            crate::core::validation_at(
                error,
                crate::error::context!("FolderReplacement::for_target", Validate, Some("current")),
            )
        };
        if current.id != self.snapshot.id || current.extra != self.snapshot.extra {
            return Err(Error::InvalidInput {
                reason: "folder identity or native fields differ from the fresh snapshot",
                issue: crate::InputIssue::Incompatible,
                context: crate::error::context!(
                    "FolderReplacement::for_target",
                    Validate,
                    Some("current")
                ),
            });
        }
        if let Some(patch) = &self.advanced {
            patch.validate_existing(current).map_err(invalid_current)?;
        }
        let desired = self.desired().map_err(invalid_patch)?;
        desired.validate_for_write(style).map_err(|error| {
            if desired.path.style() != style {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "FolderReplacement::for_target",
                        Validate,
                        Some("style")
                    ),
                )
            } else {
                invalid_patch(error)
            }
        })?;
        Ok(desired)
    }

    // Rebuild only the current item's overlay during readback.
    pub(crate) fn desired(&self) -> Result<std::borrow::Cow<'_, FolderConfig>> {
        let Some(patch) = &self.advanced else {
            return Ok(std::borrow::Cow::Borrowed(&self.snapshot));
        };
        let serde_json::Value::Object(fields) = patch.body()? else {
            return Err(invalid_folder("expected folder settings object"));
        };
        let mut desired = self.snapshot.clone();
        desired.extra.extend(fields);
        Ok(std::borrow::Cow::Owned(desired))
    }
}

/// A bounded collection with distinct folder identities.
#[derive(Clone, Debug)]
pub struct FolderReplacements(Vec<FolderReplacement>);
impl FolderReplacements {
    /// Explicitly select an empty collection, removing every registration.
    pub fn clear_all() -> Self {
        Self(Vec::new())
    }

    /// Reject empty, duplicate or oversized collections.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the selection is empty or repeats a folder identifier. Returns
    /// `LimitExceeded` when input exceeds its size budget.
    pub fn new(items: Vec<FolderReplacement>) -> Result<Self> {
        if items.is_empty() {
            return Err(Error::InvalidInput {
                reason: "select replacements or explicitly clear all folders",
                issue: crate::InputIssue::Missing,
                context: crate::error::context!("FolderReplacements::new", Validate, Some("items")),
            });
        }
        crate::internal::validate::bounded(
            items.len(),
            crate::internal::limits::MAX_REPLACE_FOLDER_CONFIGURATIONS,
            "too many replacement folders",
        )
        .map_err(|failure| {
            crate::core::bounded_input(
                failure,
                crate::LimitResource::InputItems,
                crate::InputIssue::OutOfRange,
                crate::error::context!("FolderReplacements::new", Validate, Some("items")),
            )
        })?;
        let mut ids = std::collections::BTreeSet::new();
        if items.iter().any(|item| !ids.insert(item.id())) {
            return Err(Error::InvalidInput {
                reason: "duplicate replacement folder identifier",
                issue: crate::InputIssue::Forbidden,
                context: crate::error::context!("FolderReplacements::new", Validate, Some("items")),
            });
        }
        Ok(Self(items))
    }
    /// Borrow replacements in caller order.
    pub fn items(&self) -> &[FolderReplacement] {
        &self.0
    }
}

impl FolderConfig {
    pub(crate) fn validate_for_write(&self, style: PathStyle) -> Result<()> {
        validate_registration(&self.id, &self.path, Some(&self.label), style)?;
        if ["id", "label", "paused", "path"]
            .iter()
            .any(|key| self.extra.contains_key(*key))
        {
            return Err(invalid_folder("folder extension shadows a typed field"));
        }
        let advanced = self.advanced_configuration()?;
        advanced.validate_for_write()?;
        validate_folder_policy(&self.extra, style)
    }
}

// In the legacy advanced patch writer only the bounded JSON sink returns
// OutOfRange. The field validators report malformed selections as Format.
fn patch_size_error(error: Error) -> Error {
    match error {
        Error::InvalidInput {
            issue: crate::InputIssue::OutOfRange,
            context,
            ..
        } => Error::LimitExceeded {
            resource: LimitResource::InputBytes,
            limit: limits::MAX_PATCH_TOTAL_BYTES,
            context,
        },
        other => other,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FolderPolicyWire {
    order: Option<crate::FolderPullOrder>,
    #[serde(rename = "selectiveEnabled")]
    _selective_enabled: Option<bool>,
    rescan_interval_s: Option<u32>,
    fs_watcher_enabled: Option<bool>,
    fs_watcher_delay_s: Option<f64>,
    fs_watcher_timeout_s: Option<u32>,
    scan_progress_interval_s: Option<i32>,
    disable_initial_scan: Option<bool>,
    versioning: Option<crate::FolderVersioningConfiguration>,
    devices: Option<Vec<invitations::FolderPeer>>,
}

fn validate_folder_policy(
    extra: &BTreeMap<String, serde_json::Value>,
    style: PathStyle,
) -> Result<()> {
    let policy = FolderPolicyWire::deserialize(serde::de::value::MapDeserializer::<
        _,
        serde_json::Error,
    >::new(
        extra.iter().map(|(key, value)| (key.as_str(), value)),
    ))
    .map_err(|_| invalid_folder("invalid native folder policy"))?;
    if matches!(policy.order, Some(crate::FolderPullOrder::Unknown(_))) {
        return Err(invalid_folder("unknown folder pull order"));
    }

    let mut scan = crate::FolderScanPatch::default();
    if let Some(value) = policy.rescan_interval_s {
        scan = scan.rescan_interval_seconds(value);
    }
    if let Some(value) = policy.fs_watcher_enabled {
        scan = scan.watcher(value);
    }
    if let Some(value) = policy.fs_watcher_delay_s {
        scan = scan.watcher_delay_seconds(value);
    }
    if let Some(value) = policy.fs_watcher_timeout_s {
        scan = scan.watcher_timeout_seconds(value);
    }
    if let Some(value) = policy.scan_progress_interval_s {
        scan = scan.progress_interval_seconds(ScanProgressInterval::from_wire(value)?);
    }
    if let Some(value) = policy.disable_initial_scan {
        scan = scan.disable_initial_scan(value);
    }
    if !scan.is_empty() {
        scan.validate_for_write()?;
    }
    if let Some(versioning) = policy.versioning {
        let path = &versioning.filesystem_path;
        match versioning.filesystem_type.as_str() {
            "basic" => validate::bounded(
                path.len(),
                limits::MAX_TARGET_PATH_BYTES,
                "archive path exceeds its byte limit",
            )
            .map_err(folder_error(LimitResource::PathBytes))?,
            "ftp" | "sftp" => validate::bounded(
                path.len(),
                limits::MAX_URL_BYTES,
                "archive URI exceeds its byte limit",
            )
            .map_err(folder_error(LimitResource::UrlBytes))?,
            _ => {}
        }
        versioning.validate_for_target(style)?;
    }
    if let Some(peers) = policy.devices {
        validate_peers(&peers)?;
    }
    Ok(())
}

pub(crate) fn validate_peers(peers: &[invitations::FolderPeer]) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for peer in peers {
        if !seen.insert(peer.device_id.as_str()) {
            return Err(invalid_folder("duplicate folder peer"));
        }
        if let Some(password) = peer.extra.get("encryptionPassword") {
            let text = password
                .as_str()
                .ok_or_else(|| invalid_folder("folder password must be a string"))?;
            if !text.is_empty() {
                EncryptionPassword::parse(text)?;
            }
        }
    }
    Ok(())
}

#[test]
fn replacements_reject_injected_fields_and_encryption_migrations() -> Result<()> {
    let style = PathStyle::Unix;
    let mut folder = FolderConfig {
        id: FolderId::parse("test")?,
        label: String::new(),
        paused: false,
        path: TargetPath::remote(style, "/test")?,
        extra: BTreeMap::from([("type".into(), "sendreceive".into())]),
    };
    let replacement = FolderReplacement::from_snapshot(&folder)?;
    assert!(replacement.for_target(&folder, style).is_ok());
    let transition = replacement
        .clone()
        .advanced(
            crate::FolderAdvancedPatch::default().folder_type(crate::FolderType::ReceiveEncrypted),
        )
        .for_target(&folder, style)
        .unwrap_err();
    assert!(matches!(
        transition,
        Error::InvalidInput {
            issue: crate::InputIssue::Format,
            ..
        }
    ));
    assert_eq!(
        transition.location().entry(),
        "FolderReplacement::for_target"
    );
    assert_eq!(transition.location().parameter(), Some("current"));
    let mut injected = folder.clone();
    injected.extra.insert("unknown".into(), true.into());
    assert!(FolderReplacement::from_snapshot(&injected)?
        .for_target(&folder, style)
        .is_err());
    injected.extra.insert("path".into(), "elsewhere".into());
    assert!(FolderReplacement::from_snapshot(&injected).is_err());
    assert!(FolderReplacements::new(vec![replacement.clone(); 1025]).is_err());
    assert!(FolderReplacements::new(vec![replacement.clone(); 2]).is_err());
    assert_eq!(FolderReplacements::new(vec![replacement])?.items().len(), 1);
    folder
        .extra
        .insert("type".into(), "receiveencrypted".into());
    assert!(FolderReplacement::from_snapshot(&folder)?
        .advanced(crate::FolderAdvancedPatch::default().folder_type(crate::FolderType::SendOnly))
        .for_target(&folder, style)
        .is_err());
    folder.extra.insert(
        "minDiskFree".into(),
        serde_json::json!({"value":101,"unit":"%"}),
    );
    assert!(folder.validate_for_write(style).is_err());
    Ok(())
}

#[test]
fn merged_templates_validate_remote_versioning_and_nested_policies() -> Result<()> {
    let style = PathStyle::Unix;
    let options =
        CreateFolderOptions::new(FolderId::parse("id")?, TargetPath::remote(style, "/data")?);
    assert!(options.is_empty());
    assert_eq!(
        options
            .clone()
            .clear_label()
            .paused(false)
            .selected_field_count(),
        2
    );
    options.validate_for_target(style)?;
    assert!(options.validate_for_target(PathStyle::Windows).is_err());
    let mut body = serde_json::json!({
    "id":"id","path":"/data","label":"folder","paused":true,
    "versioning":{"type":"simple","params":{"keep":"4","cleanoutDays":"0"},
    "cleanupIntervalS":3600,"fsType":"ftp","fsPath":"ftp://example.invalid/archive"}
    });
    options.validate_merged(&body, style)?;
    body["versioning"]["fsPath"] = "ftp://example.invalid:0/archive".into();
    assert!(options.validate_merged(&body, style).is_err());
    body["versioning"]["fsPath"] = "sftp://example.invalid/archive".into();
    assert!(options.validate_merged(&body, style).is_err());
    body["versioning"]["fsType"] = "sftp".into();
    options.validate_merged(&body, style)?;
    body["scanProgressIntervalS"] = (-2).into();
    assert!(options.validate_merged(&body, style).is_err());
    body["scanProgressIntervalS"] = (-1).into();
    body["xattrFilter"] =
        serde_json::json!({"entries":[],"maxSingleEntrySize":1,"maxTotalSize":1,"future":true});
    assert!(options.validate_merged(&body, style).is_err());
    Ok(())
}

#[test]
fn native_folder_templates_round_trip_through_both_write_paths() -> Result<()> {
    let style = PathStyle::Unix;
    let options =
        CreateFolderOptions::new(FolderId::parse("id")?, TargetPath::remote(style, "/data")?);
    let check = |body: &serde_json::Value, accepted: bool| -> Result<()> {
        assert_eq!(options.validate_merged(body, style).is_ok(), accepted);
        let folder = WireFolder::deserialize(body).unwrap().into_config(style)?;
        let projected = FolderReplacement::from_snapshot(&folder)
            .and_then(|replacement| replacement.for_target(&folder, style));
        assert_eq!(projected.is_ok(), accepted);
        if let Ok(projected) = projected {
            assert!(projected.extra == folder.extra);
        }
        Ok(())
    };
    // v2.33.2 defaults with a synthetic folder, path and self device.
    let mut body: serde_json::Value = serde_json::from_str(r#"{
        "id": "id",
        "label": "",
        "filesystemType": "basic",
        "path": "/data",
        "type": "sendreceive",
        "devices": [{"deviceID": "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA", "introducedBy": "", "encryptionPassword": ""}],
        "rescanIntervalS": 3600,
        "fsWatcherEnabled": true,
        "fsWatcherDelayS": 10,
        "fsWatcherTimeoutS": 0,
        "ignorePerms": false,
        "autoNormalize": true,
        "minDiskFree": {"value": 0, "unit": ""},
        "versioning": {"type": "", "params": {}, "cleanupIntervalS": 3600, "fsPath": "", "fsType": "basic"},
        "copiers": 0,
        "pullerMaxPendingKiB": 0,
        "hashers": 0,
        "order": "random",
        "ignoreDelete": false,
        "scanProgressIntervalS": -1,
        "pullerPauseS": 0,
        "pullerDelayS": 1,
        "maxConflicts": 10,
        "disableSparseFiles": false,
        "paused": false,
        "markerName": ".verysync",
        "copyOwnershipFromParent": false,
        "modTimeWindowS": 0,
        "maxConcurrentWrites": 16,
        "disableFsync": false,
        "blockPullOrder": "standard",
        "copyRangeMethod": "standard",
        "caseSensitiveFS": false,
        "junctionsAsDirs": false,
        "syncOwnership": false,
        "sendOwnership": false,
        "syncXattrs": false,
        "sendXattrs": false,
        "blockIndexing": false,
        "xattrFilter": {"entries": [], "maxSingleEntrySize": 1024, "maxTotalSize": 4096},
        "backuponly": false,
        "readOnlySecret": "",
        "readWriteSecret": "",
        "selectiveEnabled": false,
        "tags": [],
        "autoRepairtMarker": false,
        "secretKey": "",
        "encryptPasswod": "",
        "disableInitialScan": false,
        "pullerSessionEnabled": true,
        "antsPullerEnabled": true,
        "ignoreLivePhotos": false
    }"#).unwrap();
    check(&body, true)?;
    for (value, unit) in [(1, ""), (-1, "GB"), (0, "future"), (101, "%")] {
        let mut invalid = body.clone();
        invalid["minDiskFree"] = serde_json::json!({"value":value,"unit":unit});
        check(&invalid, false)?;
    }
    for scheme in ["ftp", "sftp"] {
        body["versioning"] = serde_json::json!({
            "type":"simple", "params":{"keep":"3"}, "cleanupIntervalS":3600,
            "fsType":scheme, "fsPath":format!("{scheme}://127.0.0.1:49876/archive")
        });
        check(&body, true)?;
        for (key, value) in [
            ("keep", "0"),
            ("keep", "bad"),
            ("cleanoutDays", "-1"),
            ("cleanoutDays", "2147483648"),
        ] {
            let mut invalid = body.clone();
            invalid["versioning"]["params"][key] = value.into();
            check(&invalid, false)?;
        }
        let mut invalid = body.clone();
        invalid["versioning"]["params"] = serde_json::json!({});
        check(&invalid, false)?;
        invalid = body.clone();
        invalid["versioning"]["fsType"] = if scheme == "ftp" { "sftp" } else { "ftp" }.into();
        check(&invalid, false)?;
        body["versioning"]["fsPath"] = format!("{scheme}://reader:p%40ss@host:0/archive").into();
        check(&body, false)?;
        body["versioning"]["fsPath"] = format!("{scheme}://reader:p%40ss@host/archive").into();
        check(&body, true)?;
    }
    body["versioning"]["fsPath"] = "sftp://reader@host/archive?privateKey=%2Fkey".into();
    check(&body, true)
}

#[test]
fn patch_validation_distinguishes_clear_omission_and_overflow() -> Result<()> {
    let folder = FolderPatch::default();
    assert!(folder.is_empty() && folder.validate().is_err());
    let folder = folder.clear_label().paused(false);
    assert_eq!(folder.selected_field_count(), 2);
    folder.validate()?;
    let error = folder.label("x".repeat(1025)).validate().unwrap_err();
    assert_eq!(error.location().parameter(), Some("label"));
    assert!(matches!(
        error,
        Error::LimitExceeded {
            resource: LimitResource::InputBytes,
            limit: 1024,
            ..
        }
    ));

    let advanced = FolderAdvancedPatch::default();
    assert!(advanced.is_empty() && advanced.validate().is_err());
    let advanced = advanced
        .clear_tags()
        .max_conflicts(ConflictCopyLimit::Unlimited);
    assert_eq!(advanced.selected_field_count(), 2);
    assert_eq!(advanced.body()?["maxConflicts"], -1);
    assert!(advanced
        .max_conflicts(ConflictCopyLimit::Copies(std::num::NonZeroU32::MAX))
        .validate()
        .is_err());

    let scan = FolderScanPatch::default();
    assert!(scan.is_empty() && scan.validate().is_err());
    let scan = scan
        .watcher(false)
        .progress_interval_seconds(ScanProgressInterval::NativeDefault);
    assert_eq!(scan.selected_field_count(), 2);
    scan.validate()?;
    assert_eq!(
        serde_json::to_value(&scan).expect("valid scan")["scanProgressIntervalS"],
        -1
    );
    assert!(scan
        .progress_interval_seconds(ScanProgressInterval::Seconds(std::num::NonZeroU32::MAX))
        .validate()
        .is_err());
    Ok(())
}

#[test]
fn nested_folder_validation_identifies_the_public_operation_and_parameter() -> Result<()> {
    let patch =
        FolderAdvancedPatch::default().folder_type(FolderType::Unknown("receive-encrypted".into()));
    let error = patch.validate().unwrap_err();
    assert!(matches!(
        error,
        Error::InvalidInput {
            issue: crate::InputIssue::Format,
            ..
        }
    ));
    assert_eq!(error.location().entry(), "FolderAdvancedPatch::validate");
    assert_eq!(error.location().parameter(), Some("folder_type"));
    let options = CreateFolderOptions::new(
        FolderId::parse("test")?,
        TargetPath::remote(PathStyle::Unix, "/data")?,
    );
    let error = options.advanced_configuration(patch).unwrap_err();
    assert!(matches!(
        error,
        Error::InvalidInput {
            issue: crate::InputIssue::Format,
            ..
        }
    ));
    assert_eq!(
        error.location().entry(),
        "CreateFolderOptions::advanced_configuration"
    );
    assert_eq!(error.location().parameter(), Some("patch"));
    let error = FolderAdvancedPatch::default()
        .copiers(u32::MAX)
        .validate()
        .unwrap_err();
    assert!(matches!(
        error,
        Error::InvalidInput {
            issue: crate::InputIssue::OutOfRange,
            ..
        }
    ));
    assert_eq!(error.location().entry(), "FolderAdvancedPatch::validate");
    assert_eq!(error.location().parameter(), Some("copiers"));
    Ok(())
}
