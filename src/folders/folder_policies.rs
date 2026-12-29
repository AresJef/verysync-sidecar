//! Native folder type, block/copy strategy and extended-attribute filters.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// Choose the direction of synchronization for a folder. Check the stored type after applying it.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
pub enum FolderType {
    /// Native bidirectional folder type.
    #[serde(rename = "sendreceive")]
    SendReceive,
    /// Native send-only folder type.
    #[serde(rename = "sendonly")]
    SendOnly,
    /// Native receive-only folder type.
    #[serde(rename = "receiveonly")]
    ReceiveOnly,
    /// Initial receive-encrypted type; existing transitions to or from it are refused.
    #[serde(rename = "receiveencrypted")]
    ReceiveEncrypted,
    /// Unknown native readback; typed edits reject it.
    #[serde(untagged)]
    Unknown(String),
}
impl FolderType {
    pub(crate) fn native_name(&self) -> &str {
        match self {
            Self::SendReceive => "sendreceive",
            Self::SendOnly => "sendonly",
            Self::ReceiveOnly => "receiveonly",
            Self::ReceiveEncrypted => "receiveencrypted",
            Self::Unknown(v) => v,
        }
    }
}
impl fmt::Debug for FolderType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SendReceive => f.write_str("FolderType::SendReceive"),
            Self::SendOnly => f.write_str("FolderType::SendOnly"),
            Self::ReceiveOnly => f.write_str("FolderType::ReceiveOnly"),
            Self::ReceiveEncrypted => f.write_str("FolderType::ReceiveEncrypted"),
            Self::Unknown(_) => f.write_str("FolderType::Unknown([REDACTED])"),
        }
    }
}

/// Choose how to fetch blocks within a file. Set file priority separately with folder scheduling.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
pub enum BlockPullOrder {
    /// Native standard block selection.
    #[serde(rename = "standard")]
    Standard,
    /// Native random block selection.
    #[serde(rename = "random")]
    Random,
    /// Native sequential block selection.
    #[serde(rename = "inOrder")]
    InOrder,
    /// Unknown native readback; typed edits reject it.
    #[serde(untagged)]
    Unknown(String),
}
impl fmt::Debug for BlockPullOrder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Standard => f.write_str("BlockPullOrder::Standard"),
            Self::Random => f.write_str("BlockPullOrder::Random"),
            Self::InOrder => f.write_str("BlockPullOrder::InOrder"),
            Self::Unknown(_) => f.write_str("BlockPullOrder::Unknown([REDACTED])"),
        }
    }
}

/// Select a copy strategy. Filesystem support determines which operations can run.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
pub enum CopyRangeMethod {
    /// Native standard copy selection.
    #[serde(rename = "standard")]
    Standard,
    /// Native copy_file_range selection; actual OS use is separate.
    #[serde(rename = "copy_file_range")]
    CopyFileRange,
    /// Native ioctl selection; actual filesystem support is separate.
    #[serde(rename = "ioctl")]
    Ioctl,
    /// Native sendfile selection; actual OS use is separate.
    #[serde(rename = "sendfile")]
    Sendfile,
    /// Native duplicate-extents selection; actual filesystem support is separate.
    #[serde(rename = "duplicate_extents")]
    DuplicateExtents,
    /// Native selection of its available strategies and fallback policy.
    #[serde(rename = "all")]
    All,
    /// Unknown native readback; typed edits reject it.
    #[serde(untagged)]
    Unknown(String),
}
impl fmt::Debug for CopyRangeMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Standard => f.write_str("CopyRangeMethod::Standard"),
            Self::CopyFileRange => f.write_str("CopyRangeMethod::CopyFileRange"),
            Self::Ioctl => f.write_str("CopyRangeMethod::Ioctl"),
            Self::Sendfile => f.write_str("CopyRangeMethod::Sendfile"),
            Self::DuplicateExtents => f.write_str("CopyRangeMethod::DuplicateExtents"),
            Self::All => f.write_str("CopyRangeMethod::All"),
            Self::Unknown(_) => f.write_str("CopyRangeMethod::Unknown([REDACTED])"),
        }
    }
}

/// One ordered native extended-attribute name rule. Target pattern semantics
/// apply; the SDK does not reinterpret it as a controller regular expression.
#[derive(Clone, PartialEq, Deserialize, Serialize)]
pub struct ExtendedAttributeRule {
    #[serde(rename = "match")]
    pattern: String,
    permit: bool,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}
impl ExtendedAttributeRule {
    /// Retain a nonempty bounded native pattern and its explicit permit flag.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for empty patterns or controls and `LimitExceeded` above 4,096
    /// bytes.
    pub fn new(pattern: impl Into<String>, permit: bool) -> Result<Self> {
        let value = Self {
            pattern: pattern.into(),
            permit,
            extra: BTreeMap::new(),
        };
        value.validate(crate::error::context!(
            "ExtendedAttributeRule::new",
            Validate,
            Some("pattern")
        ))?;
        Ok(value)
    }
    /// Explicitly inspect the exact target pattern.
    pub fn pattern(&self) -> &str {
        &self.pattern
    }
    /// Whether this rule permits matching target attributes.
    pub fn permits(&self) -> bool {
        self.permit
    }
    fn validate(&self, context: crate::ErrorContext) -> Result<()> {
        if self.pattern.len() > 4096 {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::InputBytes,
                limit: 4096,
                context,
            });
        }
        if self.pattern.is_empty() || self.pattern.chars().any(char::is_control) {
            return Err(Error::invalid_input(
                "attribute patterns must be nonempty and free of control characters",
                context,
            ));
        }
        Ok(())
    }
}
impl fmt::Debug for ExtendedAttributeRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtendedAttributeRule")
            .field("permit", &self.permit)
            .finish_non_exhaustive()
    }
}
/// Ordered native attribute rules and explicit size selectors. Actual metadata
/// collection/transfer and filesystem support are independently observable.
#[derive(Clone, PartialEq, Deserialize, Serialize)]
pub struct ExtendedAttributeFilter {
    entries: Vec<ExtendedAttributeRule>,
    #[serde(rename = "maxSingleEntrySize")]
    max_single_entry_size: u32,
    #[serde(rename = "maxTotalSize")]
    max_total_size: u32,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}
impl ExtendedAttributeFilter {
    /// Choose 0..=512 ordered rules and native byte-size selectors. Zero values
    /// retain native interpretation; the SDK does not reserve memory or space.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an invalid rule or size selector and
    /// `LimitExceeded` for more than 512 rules or a pattern over 4,096 bytes.
    pub fn new(
        entries: Vec<ExtendedAttributeRule>,
        max_single_entry_size: u32,
        max_total_size: u32,
    ) -> Result<Self> {
        let value = Self {
            entries,
            max_single_entry_size,
            max_total_size,
            extra: BTreeMap::new(),
        };
        value.validate()?;
        Ok(value)
    }
    /// Inspect the rules in their original order.
    pub fn rules(&self) -> &[ExtendedAttributeRule] {
        &self.entries
    }
    /// Actual native maximum individual attribute size selector.
    pub fn max_single_entry_size(&self) -> u32 {
        self.max_single_entry_size
    }
    /// Actual native total size selector.
    pub fn max_total_size(&self) -> u32 {
        self.max_total_size
    }
    pub(crate) fn validate(&self) -> Result<()> {
        let entries =
            || crate::error::context!("ExtendedAttributeFilter::new", Validate, Some("entries"));
        if self.entries.len() > 512 {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::InputItems,
                limit: 512,
                context: entries(),
            });
        }
        if self.max_single_entry_size > i32::MAX as u32 || self.max_total_size > i32::MAX as u32 {
            return Err(Error::InvalidInput {
                reason: "attribute size exceeds the signed native range",
                issue: crate::InputIssue::OutOfRange,
                context: if self.max_single_entry_size > i32::MAX as u32 {
                    crate::error::context!(
                        "ExtendedAttributeFilter::new",
                        Validate,
                        Some("max_single_entry_size")
                    )
                } else {
                    crate::error::context!(
                        "ExtendedAttributeFilter::new",
                        Validate,
                        Some("max_total_size")
                    )
                },
            });
        }
        for (index, rule) in self.entries.iter().enumerate() {
            rule.validate(entries()).map_err(|error| {
                crate::core::validation_at(error, entries().detail(Some("pattern"), Some(index)))
            })?;
        }
        Ok(())
    }
}
impl fmt::Debug for ExtendedAttributeFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtendedAttributeFilter")
            .field("rule_count", &self.entries.len())
            .field("max_single_entry_size", &self.max_single_entry_size)
            .field("max_total_size", &self.max_total_size)
            .finish_non_exhaustive()
    }
}
impl ExtendedAttributeFilter {
    pub(crate) fn validate_for_write(&self) -> Result<()> {
        if !self.extra.is_empty() || self.entries.iter().any(|rule| !rule.extra.is_empty()) {
            return Err(Error::invalid_input(
                "unknown extended attribute fields cannot be written",
                crate::error::context!(
                    "FolderAdvancedPatch::validate",
                    Validate,
                    Some("extended_attribute_filter")
                ),
            ));
        }
        crate::internal::validate::patch_array(self.entries.len(), false)
            .map_err(super::folder_error(crate::LimitResource::InputItems))?;
        for rule in &self.entries {
            crate::internal::validate::patch_text(rule.pattern())
                .map_err(super::folder_error(crate::LimitResource::InputBytes))?;
        }
        self.validate()
    }
}

#[test]
fn attribute_limits_and_native_ranges_identify_the_rejected_argument() -> Result<()> {
    let error = ExtendedAttributeRule::new("x".repeat(4097), true).unwrap_err();
    assert!(matches!(
        error,
        Error::LimitExceeded {
            resource: crate::LimitResource::InputBytes,
            limit: 4096,
            ..
        }
    ));
    assert_eq!(error.location().entry(), "ExtendedAttributeRule::new");
    assert_eq!(error.location().parameter(), Some("pattern"));
    for pattern in ["", "a\n"] {
        let error = ExtendedAttributeRule::new(pattern, true).unwrap_err();
        assert!(matches!(
            error,
            Error::InvalidInput {
                issue: crate::InputIssue::Format,
                ..
            }
        ));
        assert_eq!(error.location().entry(), "ExtendedAttributeRule::new");
        assert_eq!(error.location().parameter(), Some("pattern"));
    }
    let rule = ExtendedAttributeRule::new("*", true)?;
    let error = ExtendedAttributeFilter::new(vec![rule; 513], 0, 0).unwrap_err();
    assert!(matches!(
        error,
        Error::LimitExceeded {
            resource: crate::LimitResource::InputItems,
            limit: 512,
            ..
        }
    ));
    assert_eq!(error.location().entry(), "ExtendedAttributeFilter::new");
    assert_eq!(error.location().parameter(), Some("entries"));
    for (single, total, argument) in [
        (u32::MAX, 0, "max_single_entry_size"),
        (0, u32::MAX, "max_total_size"),
    ] {
        let error = ExtendedAttributeFilter::new(Vec::new(), single, total).unwrap_err();
        assert!(matches!(
            error,
            Error::InvalidInput {
                issue: crate::InputIssue::OutOfRange,
                ..
            }
        ));
        assert_eq!(error.location().entry(), "ExtendedAttributeFilter::new");
        assert_eq!(error.location().parameter(), Some(argument));
    }
    Ok(())
}
