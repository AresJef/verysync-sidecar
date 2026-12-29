//! Explicit folder pull order and byte-based transfer limits.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// The fixed engine's file pull-order values. This does not change block order.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum FolderPullOrder {
    /// Random file order.
    Random,
    /// Alphabetic file order.
    Alphabetic,
    /// Smallest files first.
    SmallestFirst,
    /// Largest files first.
    LargestFirst,
    /// Oldest files first.
    OldestFirst,
    /// Newest files first.
    NewestFirst,
    /// Unknown readback; typed writes reject it.
    #[serde(untagged)]
    Unknown(String),
}
impl fmt::Debug for FolderPullOrder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Random => "FolderPullOrder::Random",
            Self::Alphabetic => "FolderPullOrder::Alphabetic",
            Self::SmallestFirst => "FolderPullOrder::SmallestFirst",
            Self::LargestFirst => "FolderPullOrder::LargestFirst",
            Self::OldestFirst => "FolderPullOrder::OldestFirst",
            Self::NewestFirst => "FolderPullOrder::NewestFirst",
            Self::Unknown(_) => "FolderPullOrder::Unknown([REDACTED])",
        })
    }
}
/// Actual folder scheduling fields; other advanced settings remain unmodeled.
#[derive(Clone, Deserialize)]
pub struct FolderSchedulingConfig {
    /// Actual file order, independently of currently active files.
    #[serde(rename = "order")]
    pub pull_order: FolderPullOrder,
    /// Other folder settings, potentially including private keys and paths.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for FolderSchedulingConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderSchedulingConfig")
            .field("pull_order", &self.pull_order)
            .finish_non_exhaustive()
    }
}
/// Actual readback after setting one folder's file order.
#[derive(Clone, Debug)]
pub struct FolderSchedulingUpdate {
    /// Actual current scheduling snapshot.
    pub configuration: FolderSchedulingConfig,
    /// Whether the explicitly requested order matches current readback.
    pub requested_order_match: bool,
}
/// The selected file's position in a verified first page of need.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FilePriorityState {
    /// The file is currently being transferred.
    InProgress,
    /// The file is first in the waiting queue.
    FirstQueued,
    /// The file is visible, but not at the front of the waiting queue.
    Waiting,
    /// The file is outside this page or no longer in need.
    Unobserved,
}

/// The original priority request, if dispatched, and a separate need read.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct FilePriorityReport {
    /// Dispatch and response evidence for the optional priority request.
    pub write: crate::ManagementWriteEvidence,
    /// Original need page returned by the request, if it was sent.
    pub original: crate::Result<Option<crate::NeedPage>>,
    /// Selected file's position in the original reply, when the page verifies.
    pub original_position: Option<FilePriorityState>,
    /// Exact position before submission, when readable.
    pub before: Option<FilePriorityState>,
    /// Latest exact position in a verified page.
    pub current: Option<FilePriorityState>,
    /// Independent need page, including the untouched neighboring entries.
    pub current_need: Option<crate::NeedPage>,
    /// Why the later need page could not be verified.
    pub observation_error: Option<crate::Error>,
}

impl FilePriorityReport {
    /// Classify the current priority and preserve an earlier promotion that
    /// only the original verified response shows. Check file bytes separately.
    pub fn completion(&self) -> crate::OperationCompletion {
        use crate::OperationCompletion as Completion;
        match self.current {
            Some(FilePriorityState::FirstQueued | FilePriorityState::InProgress) => {
                Completion::Completed
            }
            _ if matches!(
                self.original_position,
                Some(FilePriorityState::FirstQueued | FilePriorityState::InProgress)
            ) =>
            {
                Completion::PartiallyCompleted
            }
            Some(FilePriorityState::Waiting) => Completion::GoalNotMet,
            Some(FilePriorityState::Unobserved) => Completion::Unconfirmed,
            None if !self.write.dispatched
                || (self.write.response_complete
                    && matches!(
                        self.original,
                        Err(crate::Error::Authentication { .. } | crate::Error::AccessDenied { .. })
                    )) =>
            {
                Completion::GoalNotMet
            }
            None => Completion::Unconfirmed,
        }
    }
}

/// Actual global byte-rate settings. Zero means unlimited for this limiter.
#[derive(Clone, Deserialize)]
pub struct GlobalBandwidthConfig {
    /// Upload limit in KiB/s (1024 bytes per second per unit).
    #[serde(rename = "maxSendKbps")]
    pub max_send_kib_per_second: u32,
    /// Download limit in KiB/s (1024 bytes per second per unit).
    #[serde(rename = "maxRecvKbps")]
    pub max_receive_kib_per_second: u32,
    /// Whether the global limit also applies to connections classified as local.
    #[serde(rename = "limitBandwidthInLan")]
    pub limit_in_lan: bool,
    /// Additional settings, potentially private.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for GlobalBandwidthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GlobalBandwidthConfig")
            .field("max_send_kib_per_second", &self.max_send_kib_per_second)
            .field(
                "max_receive_kib_per_second",
                &self.max_receive_kib_per_second,
            )
            .field("limit_in_lan", &self.limit_in_lan)
            .finish_non_exhaustive()
    }
}
/// Partial global bandwidth settings; omitted fields are never submitted.
#[derive(Clone, Debug, Default, Serialize)]
pub struct BandwidthPatch {
    #[serde(rename = "maxSendKbps", skip_serializing_if = "Option::is_none")]
    send: Option<u32>,
    #[serde(rename = "maxRecvKbps", skip_serializing_if = "Option::is_none")]
    receive: Option<u32>,
    #[serde(
        rename = "limitBandwidthInLan",
        skip_serializing_if = "Option::is_none"
    )]
    lan: Option<bool>,
}
impl BandwidthPatch {
    /// Set upload KiB/s; Unlimited explicitly removes this global rate limit.
    pub fn max_send_kib_per_second(mut self, value: crate::RateLimitKibPerSecond) -> Self {
        self.send = Some(value.get());
        self
    }
    /// Set download KiB/s; Unlimited explicitly removes this global rate limit.
    pub fn max_receive_kib_per_second(mut self, value: crate::RateLimitKibPerSecond) -> Self {
        self.receive = Some(value.get());
        self
    }
    /// Apply global limits to local connections with `true` or exempt them with
    /// `false`. The engine decides which connections are local.
    pub fn limit_in_lan(mut self, value: bool) -> Self {
        self.lan = Some(value);
        self
    }
    /// Check the selected bandwidth limits.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid field selection or incompatible values.
    pub fn validate(&self) -> Result<()> {
        self.validate_for_write()
    }
    pub(crate) fn validate_for_write(&self) -> Result<()> {
        if self.is_empty() {
            return Err(Error::InvalidInput {
                reason: "bandwidth patch must contain at least one field",
                issue: crate::InputIssue::Missing,
                context: crate::error::context!("BandwidthPatch::validate", Validate, None),
            });
        }
        if let Some(send) = self.send {
            validate_rate(send).map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "BandwidthPatch::validate",
                        Validate,
                        Some("max_send_kib_per_second")
                    ),
                )
            })?;
        }
        if let Some(receive) = self.receive {
            validate_rate(receive).map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "BandwidthPatch::validate",
                        Validate,
                        Some("max_receive_kib_per_second")
                    ),
                )
            })?;
        }
        crate::admin::preferences::validate_patch(self).map_err(|error| {
            crate::core::validation_at(
                super::patch_size_error(error),
                crate::error::context!("BandwidthPatch::validate", Validate, None),
            )
        })
    }
}
pub(crate) fn validate_rate(value: u32) -> Result<()> {
    if value > i32::MAX as u32 {
        return Err(Error::InvalidInput {
            reason: "bandwidth limit exceeds the supported signed 32-bit range",
            issue: crate::InputIssue::OutOfRange,
            context: crate::ErrorContext::request(
                "validate bandwidth",
                crate::ErrorStage::Validate,
            ),
        });
    }
    Ok(())
}

impl BandwidthPatch {
    /// Count the explicitly selected fields.
    pub fn selected_field_count(&self) -> usize {
        usize::from(self.send.is_some())
            + usize::from(self.receive.is_some())
            + usize::from(self.lan.is_some())
    }
    /// Whether no fields are selected.
    pub fn is_empty(&self) -> bool {
        self.selected_field_count() == 0
    }
}

#[test]
fn explicit_unlimited_selects_a_field_and_invalid_rates_name_it() -> Result<()> {
    use crate::RateLimitKibPerSecond::{Limited, Unlimited};
    let patch = BandwidthPatch::default();
    assert!(patch.is_empty());
    assert!(patch.validate().is_err());
    let patch = patch.max_send_kib_per_second(Unlimited);
    assert_eq!(patch.selected_field_count(), 1);
    patch.validate()?;
    assert_eq!(serde_json::to_value(&patch).unwrap()["maxSendKbps"], 0);
    let error = patch
        .max_receive_kib_per_second(Limited(std::num::NonZeroU32::MAX))
        .validate()
        .unwrap_err();
    assert_eq!(
        error.location().parameter(),
        Some("max_receive_kib_per_second")
    );
    Ok(())
}
