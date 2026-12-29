//! Exact engine ignore syntax, without host-path conversion or parser guesses.
use crate::{Error, Result};
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::BTreeMap, fmt};

/// Ordered ignore-file lines, including comments and directives.
///
/// These are engine patterns rather than native filesystem paths. The SDK
/// preserves them exactly and checks only input size and line boundaries.
#[derive(Clone)]
pub struct IgnorePatterns(Vec<String>);
impl IgnorePatterns {
    /// Retain at most 4096 lines and 256 KiB of UTF-8 content. Empty is an
    /// explicit replacement with no patterns, distinct from restoring defaults.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if an entry cannot be represented as one ignore line. Returns
    /// `LimitExceeded` when input exceeds its size budget.
    pub fn new(patterns: Vec<String>) -> Result<Self> {
        let context = || crate::error::context!("IgnorePatterns::new", Validate, Some("patterns"));
        if patterns.len() > 4096 {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::InputItems,
                limit: 4096,
                context: context(),
            });
        }
        let mut bytes = 0usize;
        for line in &patterns {
            bytes = bytes.saturating_add(line.len());
            if bytes > 262_144 {
                return Err(Error::LimitExceeded {
                    resource: crate::LimitResource::InputBytes,
                    limit: 262_144,
                    context: context(),
                });
            }
            if line.contains(['\0', '\r', '\n']) {
                return Err(Error::InvalidInput {
                    reason: "ignore pattern contains an embedded line terminator or NUL",
                    issue: crate::InputIssue::Format,
                    context: context(),
                });
            }
        }
        Ok(Self(patterns))
    }
    /// Exact ordered lines; glob/path syntax remains the engine's responsibility.
    pub fn patterns(&self) -> &[String] {
        &self.0
    }
}
impl fmt::Debug for IgnorePatterns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IgnorePatterns")
            .field("line_count", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// Global ordered default-ignore template. Reading it does not parse the rules
/// or show that any existing folder's ignore file has changed.
#[derive(Clone, Deserialize, Serialize, PartialEq)]
pub struct IgnoreDefaults {
    /// Exact ordered template lines, including comments and directives.
    pub lines: Vec<String>,
    /// Unmodeled private native values, retained during complete replacement.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for IgnoreDefaults {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IgnoreDefaults")
            .field("line_count", &self.lines.len())
            .finish_non_exhaustive()
    }
}

/// Actual ignore-file state, including a reported parsing failure.
#[derive(Clone, Deserialize)]
pub struct IgnoreSnapshot {
    /// Actual file lines. The engine returns null for an explicitly empty file.
    #[serde(rename = "ignore", deserialize_with = "nullable_lines")]
    pub patterns: Option<Vec<String>>,
    /// Actual expanded engine patterns, without SDK normalization.
    #[serde(rename = "expanded")]
    pub expanded_patterns: Vec<String>,
    /// Actual parser error, potentially containing private patterns or paths.
    #[serde(rename = "error", deserialize_with = "nullable_error")]
    pub parse_error: Option<String>,
    /// Unmodeled values, potentially private.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
fn nullable_lines<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Vec<String>>, D::Error> {
    Option::<Vec<String>>::deserialize(d)
}
fn nullable_error<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
}
impl fmt::Debug for IgnoreSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IgnoreSnapshot")
            .field("line_count", &self.patterns.as_ref().map(Vec::len))
            .field("expanded_count", &self.expanded_patterns.len())
            .field("has_parse_error", &self.parse_error.is_some())
            .finish_non_exhaustive()
    }
}
/// A parsed replacement and separately observed current file lines.
#[derive(Clone, Debug)]
pub struct IgnoreUpdate {
    /// Fresh state read after the modifying response.
    pub snapshot: IgnoreSnapshot,
    /// Exact ordered input equality; a returned null matches only empty input.
    pub requested_patterns_match: bool,
}

/// The requested scope and change to an ignore file or template.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum IgnoreChange<'a> {
    /// Write the exact ordered lines to one folder.
    Folder {
        /// Selected registered folder.
        folder: &'a crate::FolderId,
        /// New lines, including comments and directives.
        patterns: &'a IgnorePatterns,
    },
    /// Restore the engine's built-in rules in one registered folder.
    RestoreFolderDefaults(&'a crate::FolderId),
    /// Store a default template. On v2.33.2, check new folders separately.
    /// Saving this template does not apply its lines to their ignore files.
    DefaultTemplate(&'a IgnorePatterns),
}

/// One observed snapshot from the scope selected by an ignore update.
#[derive(Debug)]
#[non_exhaustive]
pub enum IgnoreReadback {
    /// Actual folder file, expanded rules, and parser result.
    Folder(IgnoreSnapshot),
    /// Stored template. Saving it neither parses the rules nor proves inheritance.
    DefaultTemplate(IgnoreDefaults),
}

/// Original reply and separate readback of a change to ignore rules.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct IgnoreWorkflowReport {
    /// Transport evidence for the optional change.
    pub write: crate::ManagementWriteEvidence,
    /// Original response or failure. An empty value means no change was needed.
    pub original: crate::Result<Option<crate::ResponseReceipt>>,
    /// Current folder rules or the current template, when available.
    pub current: Option<IgnoreReadback>,
    /// Whether the specific ordered rules or accepted native defaults match.
    pub scope_matches: Option<bool>,
    /// Failure reading back the selected scope.
    pub observation_error: Option<crate::Error>,
}

impl IgnoreWorkflowReport {
    /// Classify the readback within its scope. Check indexing separately.
    pub fn completion(&self) -> crate::OperationCompletion {
        use crate::OperationCompletion as Completion;
        match self.scope_matches {
            Some(true) => Completion::Completed,
            Some(false) => Completion::GoalNotMet,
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
