//! Selective index browsing, explicit scopes and unobserved request receipts.
use crate::{Error, FolderScope, PathStyle, Result};
use serde::Deserialize;
use std::{collections::BTreeMap, fmt};

/// Explicitly bounded tree browse request. The SDK never follows children.
#[derive(Clone, Debug)]
pub struct SelectiveBrowseOptions {
    pub(crate) scope: FolderScope,
    pub(crate) levels: u8,
    pub(crate) directories_only: bool,
}
impl SelectiveBrowseOptions {
    /// Select a scope and one level. SDK depth is bounded to 1..=32.
    pub fn new(scope: FolderScope) -> Self {
        Self {
            scope,
            levels: 1,
            directories_only: false,
        }
    }
    /// Choose a nonzero bounded tree depth.
    pub fn levels(mut self, value: u8) -> Self {
        self.levels = value;
        self
    }
    /// Request only directories, without interpreting names as local paths.
    pub fn directories_only(mut self, value: bool) -> Self {
        self.directories_only = value;
        self
    }
    pub(crate) fn validate(&self) -> Result<()> {
        if !(1..=32).contains(&self.levels) {
            return Err(Error::InvalidInput {
                reason: "selective browse depth must be between one and 32",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!(
                    "SelectiveBrowseOptions::levels",
                    Validate,
                    Some("value")
                ),
            });
        }
        Ok(())
    }
}
/// One explicit search page. Cursor and returned paths remain opaque strings.
#[derive(Clone)]
pub struct SelectiveSearchOptions {
    pub(crate) scope: FolderScope,
    pub(crate) search: String,
    pub(crate) limit: u16,
    pub(crate) cursor: Option<String>,
    pub(crate) directories_only: bool,
}
impl SelectiveSearchOptions {
    /// Search the whole folder with a default SDK page limit of 100.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for blank or NUL-containing text or `LimitExceeded` above 4,096
    /// bytes.
    pub fn new(search: impl Into<String>) -> Result<Self> {
        let result = Self {
            scope: FolderScope::Root,
            search: search.into(),
            limit: 100,
            cursor: None,
            directories_only: false,
        };
        result.validate()?;
        Ok(result)
    }
    /// Limit searching to an explicit target scope.
    pub fn scope(mut self, scope: FolderScope) -> Self {
        self.scope = scope;
        self
    }
    /// Choose 1..=1000 requested items; the response byte bound still applies.
    pub fn limit(mut self, value: crate::PageSize) -> Self {
        self.limit = value.get();
        self
    }
    /// Use the exact opaque cursor returned by a prior page.
    pub fn after_cursor(mut self, value: impl Into<String>) -> Self {
        self.cursor = Some(value.into());
        self
    }
    /// Include only directory matches.
    pub fn directories_only(mut self, value: bool) -> Self {
        self.directories_only = value;
        self
    }
    pub(crate) fn validate(&self) -> Result<()> {
        let search =
            crate::error::context!("SelectiveSearchOptions::new", Validate, Some("search"));
        if self.search.len() > 4096 {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::InputBytes,
                limit: 4096,
                context: search,
            });
        }
        if self.search.trim().is_empty() || self.search.contains('\0') {
            return Err(Error::InvalidInput {
                reason: "search text must be nonempty and free of NUL",
                issue: crate::InputIssue::Format,
                context: search,
            });
        }
        if let Some(cursor) = &self.cursor {
            let context = crate::error::context!(
                "SelectiveSearchOptions::after_cursor",
                Validate,
                Some("value")
            );
            if cursor.len() > 16384 {
                return Err(Error::LimitExceeded {
                    resource: crate::LimitResource::InputBytes,
                    limit: 16384,
                    context,
                });
            }
            if cursor.is_empty() || cursor.contains('\0') {
                return Err(Error::InvalidInput {
                    reason: "search cursor must be nonempty and free of NUL",
                    issue: crate::InputIssue::Format,
                    context,
                });
            }
        }
        Ok(())
    }
}
impl fmt::Debug for SelectiveSearchOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelectiveSearchOptions")
            .field("limit", &self.limit)
            .field("has_cursor", &self.cursor.is_some())
            .finish_non_exhaustive()
    }
}
/// An actual index entry. Names, timestamps and extra fields may be private.
#[derive(Clone, Deserialize)]
pub struct SelectiveEntry {
    /// Exact untrusted name; the SDK never joins it to a native filesystem path.
    pub name: String,
    /// Whether the entry is a directory according to the engine.
    #[serde(rename = "isdir")]
    pub is_directory: bool,
    /// Actual modification timestamp, without timezone conversion.
    #[serde(rename = "mtime")]
    pub modified: Option<String>,
    /// Reported byte size; a directory's zero is preserved as reported.
    pub size: Option<u64>,
    /// Actual selective flag; it does not certify a completed download.
    #[serde(rename = "selectived")]
    pub selected: bool,
    /// Actual engine existence observation, not a local SDK filesystem probe.
    #[serde(rename = "exists")]
    pub exists_locally: bool,
    /// Children present within the explicitly requested tree depth.
    #[serde(rename = "entry")]
    pub children: Option<SelectiveTree>,
    /// Additional actual metadata, potentially private.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for SelectiveEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelectiveEntry")
            .field("is_directory", &self.is_directory)
            .field("selected", &self.selected)
            .field("exists_locally", &self.exists_locally)
            .finish_non_exhaustive()
    }
}
/// Exact tree keys and nodes, with private names omitted from Debug.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct SelectiveTree {
    /// Untrusted engine entry names and their actual metadata.
    pub entries: BTreeMap<String, SelectiveEntry>,
}
impl fmt::Debug for SelectiveTree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelectiveTree")
            .field("entry_count", &self.entries.len())
            .finish_non_exhaustive()
    }
}
/// An actual search result with a path in the engine's index namespace.
#[derive(Clone, Deserialize)]
pub struct SelectiveMatch {
    /// Untrusted index-relative path, preserved without host normalization.
    pub path: String,
    /// Actual node fields.
    #[serde(flatten)]
    pub entry: SelectiveEntry,
}
impl fmt::Debug for SelectiveMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelectiveMatch")
            .field("entry", &self.entry)
            .finish_non_exhaustive()
    }
}
/// One actual search page; has_more is retained even on a full final page.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectiveSearchPage {
    /// Actual explicit search mode marker.
    pub search: bool,
    /// Actual page items, without automatic cursor traversal.
    pub items: Vec<SelectiveMatch>,
    /// Engine continuation flag, not an SDK count estimate.
    pub has_more: bool,
    /// Pass this opaque value to `after_cursor` when `has_more` is true.
    /// If absent, do not invent a cursor from the final path.
    pub next_cursor: Option<String>,
    /// Unmodeled values, potentially private.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for SelectiveSearchPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelectiveSearchPage")
            .field("item_count", &self.items.len())
            .field("has_more", &self.has_more)
            .finish_non_exhaustive()
    }
}
/// Explicit selection intent. Global removal can affect every connected node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectiveAction {
    /// Request selected state.
    Select,
    /// Request deselection without the global-removal flag.
    Deselect,
    /// Request removal across devices. Review the path on all peers before submitting.
    RemoveFromAll,
}
/// HTTP acknowledgement only; licensed success schema/effects remain unverified.
#[derive(Debug)]
pub struct SelectiveAcknowledgement {
    /// Actual bounded successful response, explicitly inspectable by the caller.
    pub response: crate::ResponseReceipt,
}
/// Actual selective mode settings, distinct from selected files or readiness.
#[derive(Clone, Deserialize)]
pub struct FolderSelectiveConfig {
    /// Actual configured selective-mode switch.
    #[serde(rename = "selectiveEnabled")]
    pub enabled: bool,
    /// Unmodeled fields, potentially including private keys and paths.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for FolderSelectiveConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderSelectiveConfig")
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}
/// Mode readback; this is not proof of authorized selective downloads.
#[derive(Clone, Debug)]
pub struct FolderSelectiveUpdate {
    /// Actual current configuration.
    pub configuration: FolderSelectiveConfig,
    /// Whether the explicitly requested mode matches readback.
    pub requested_mode_match: bool,
}

/// The evidence available for the selected path on this device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SelectivePathOutcome {
    /// The requested local selection flag was already present.
    AlreadyMatched,
    /// The index now reports the requested flag for the selected path.
    CurrentMatches,
    /// The call ended before entering the native request.
    NotSubmitted,
    /// The complete native response rejected the request.
    Rejected,
    /// The current selection could not be verified.
    Unconfirmed,
}

/// One selective request and a read of the selected path's index flags.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct SelectivePathReport {
    /// Which path flag was observed.
    pub outcome: SelectivePathOutcome,
    /// Readback of the folder-wide selective mode.
    pub configuration: Option<FolderSelectiveConfig>,
    /// Transport evidence for the one optional selection request.
    pub write: crate::ManagementWriteEvidence,
    /// Original acknowledgement or error. An already matching flag needs neither.
    pub original: Option<Result<SelectiveAcknowledgement>>,
    /// Selected path's last observed flags, if available.
    pub observed: Option<SelectiveEntry>,
    /// `Some(true)` means the matching entry's `exists_locally` equaled the
    /// requested value, including when both were false. `Some(false)` means
    /// they differed. `None` means no comparison was requested or made.
    /// Check `observation_error` if a later read could not find the entry.
    pub expected_index_presence_observed: Option<bool>,
    /// Reason the optional verification could not finish.
    pub observation_error: Option<Error>,
}

impl SelectivePathReport {
    /// Read the selection and index evidence. Confirm actual file bytes separately.
    pub fn operation_summary(&self) -> crate::OperationSummary<'_, SelectivePathOutcome> {
        use crate::operation_summary::{summarize_management, OperationObservation};
        summarize_management(
            self.write,
            self.completion(),
            OperationObservation::current_if(self.observed.is_some()),
            self.outcome,
            self.original
                .as_ref()
                .and_then(|reply| reply.as_ref().err()),
            self.observation_error.as_ref(),
        )
    }

    /// Summarize the reported selection flag and optional index presence goal.
    /// Confirm actual file bytes or other nodes separately.
    pub fn completion(&self) -> crate::OperationCompletion {
        match self.outcome {
            SelectivePathOutcome::AlreadyMatched | SelectivePathOutcome::CurrentMatches => {
                if self.expected_index_presence_observed == Some(false) {
                    crate::OperationCompletion::PartiallyCompleted
                } else {
                    crate::OperationCompletion::Completed
                }
            }
            SelectivePathOutcome::Unconfirmed => crate::OperationCompletion::Unconfirmed,
            _ => crate::OperationCompletion::GoalNotMet,
        }
    }
}

impl fmt::Display for SelectivePathReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.outcome {
            SelectivePathOutcome::AlreadyMatched => "This device already reported the requested selection flag.",
            SelectivePathOutcome::CurrentMatches => "This device now reports the requested selection flag.",
            SelectivePathOutcome::NotSubmitted => "The call ended before submitting a selective change.",
            SelectivePathOutcome::Rejected => "VerySync declined the selective change. Check the device's permissions and license.",
            SelectivePathOutcome::Unconfirmed => "The current selection could not be verified. Check the path on this device before trying again.",
        })?;
        if self.expected_index_presence_observed == Some(false) {
            f.write_str(" The requested index presence was not confirmed.")?;
        }
        if self.outcome == SelectivePathOutcome::NotSubmitted {
            if let Some(Err(source)) = &self.original {
                write!(f, " {source}")?;
            }
        }
        Ok(())
    }
}

impl FolderScope {
    pub(crate) fn protocol(&self, style: PathStyle) -> Result<&str> {
        match self {
            Self::Root => Ok(""),
            Self::Subpath(path) => logical_target_path(path, style),
        }
    }
}

pub(crate) fn logical_target_path(path: &crate::RelativeSubpath, style: PathStyle) -> Result<&str> {
    let value = path.as_str();
    if style == PathStyle::Windows && value.contains(['\\', ':']) {
        return Err(Error::InvalidInput {
            reason: "a logical filename contains a Windows separator or stream delimiter",
            issue: crate::InputIssue::Format,
            context: crate::ErrorContext::request(
                "validate logical target path",
                crate::ErrorStage::Validate,
            ),
        });
    }
    Ok(value)
}
