//! Typed read snapshots; missing metrics remain unknown.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{DeviceId, Error, Result};

/// Native management ping marker, independent of identity or sync health.
///
/// Unknown replies and additional fields are retained. Ordinary Debug omits
/// reply and extension values. A missing or non-string marker is an error.
#[derive(Clone, Deserialize, Serialize)]
pub struct SystemPing {
    /// Exact upstream `ping` value; only the known `pong` marker is recognized.
    #[serde(rename = "ping")]
    pub reply: String,
    /// Remaining native values, available for explicit inspection.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl SystemPing {
    /// Whether the native marker is exactly `pong`. This does not authenticate
    /// the current process or prove that scanning, peers or transfers are healthy.
    pub fn is_pong(&self) -> bool {
        self.reply == "pong"
    }
}
impl fmt::Debug for SystemPing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemPing")
            .field("is_pong", &self.is_pong())
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// An opaque upstream folder identifier, preserved without normalization.
///
/// Protocol requests encode this identifier as one query value or path segment.
/// The engine remains
/// responsible for determining whether that identifier names a configured folder.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FolderId(String);
crate::internal::redact::private_debug!(FolderId);

impl FolderId {
    /// Accept a nonempty identifier without Unicode control characters.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the identifier is empty or contains control characters.
    pub fn parse(value: &str) -> Result<Self> {
        if value.is_empty() || value.chars().any(char::is_control) {
            return Err(Error::InvalidInput {
                reason: "folder identifier must be nonempty without control characters",
                issue: if value.is_empty() {
                    crate::InputIssue::Missing
                } else {
                    crate::InputIssue::Forbidden
                },
                context: crate::error::context!("FolderId::parse", Validate, Some("value")),
            });
        }
        Ok(Self(value.to_owned()))
    }

    /// Borrow the exact upstream identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for FolderId {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}

impl Serialize for FolderId {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
impl<'de> Deserialize<'de> for FolderId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

/// A fresh engine-wide snapshot from the selected management channel.
///
/// Absent or null metrics are `None`; a reported zero is `Some(0)`. These
/// metrics describe the engine and do not establish completion of a caller's
/// file batch. Unknown fields, including unmodeled account/license data, remain
/// available explicitly in `extra` and are omitted from ordinary debug output.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemStatus {
    /// Identity in this response, checked against the connection handshake.
    #[serde(rename = "myID")]
    pub device_id: DeviceId,
    /// Reported elapsed engine uptime in seconds, when available.
    #[serde(rename = "uptime")]
    pub uptime_seconds: Option<u64>,
    /// Upstream start-time string, preserved without timezone conversion.
    pub start_time: Option<String>,
    /// Upstream current-time string, preserved without interpreting its clock.
    pub now_time: Option<String>,
    /// Runtime-allocated bytes reported as `alloc`.
    #[serde(rename = "alloc")]
    pub memory_allocated_bytes: Option<u64>,
    /// Runtime memory bytes reported as `sys`, not process RSS.
    #[serde(rename = "sys")]
    pub runtime_memory_bytes: Option<u64>,
    /// Reported machine memory size in bytes, if supplied by this build.
    #[serde(rename = "memorySize")]
    pub machine_memory_bytes: Option<u64>,
    /// Upstream CPU percentage; no per-core normalization is invented.
    pub cpu_percent: Option<f64>,
    /// Reported Go goroutine count, if supplied.
    pub goroutines: Option<u64>,
    /// Processor count reported by the engine.
    #[serde(rename = "numCPU")]
    pub processor_count: Option<u64>,
    /// Go scheduler parallelism reported by the engine.
    pub go_max_procs: Option<u64>,
    /// Target engine path separator; not a local filesystem conversion rule.
    pub path_separator: Option<String>,
    /// Unmodeled upstream fields, retained for explicit caller inspection.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl fmt::Debug for SystemStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SystemStatus")
            .field("device_id", &self.device_id)
            .field("uptime_seconds", &self.uptime_seconds)
            .field("memory_allocated_bytes", &self.memory_allocated_bytes)
            .field("goroutines", &self.goroutines)
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// An upstream folder activity state, including values unknown to this crate.
///
/// `Idle` describes the engine's current activity; it is not a guarantee that
/// arbitrary peers, files, or a business transaction have finished syncing.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum FolderState {
    /// No current folder activity reported by the engine.
    Idle,
    /// Scanning local changes.
    Scanning,
    /// Waiting to scan.
    ScanWaiting,
    /// Applying synchronization changes.
    Syncing,
    /// Waiting to synchronize.
    SyncWaiting,
    /// Performing folder cleanup.
    Cleaning,
    /// Waiting for cleanup.
    CleanWaiting,
    /// The engine reports a paused folder.
    Paused,
    /// The engine reports a folder error.
    Error,
    /// An unrecognized state string, preserved exactly.
    Unknown(String),
}
crate::internal::redact::private_debug!(FolderState);
impl FolderState {
    /// Borrow the exact protocol state string.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Idle => "idle",
            Self::Scanning => "scanning",
            Self::ScanWaiting => "scan-waiting",
            Self::Syncing => "syncing",
            Self::SyncWaiting => "sync-waiting",
            Self::Cleaning => "cleaning",
            Self::CleanWaiting => "clean-waiting",
            Self::Paused => "paused",
            Self::Error => "error",
            Self::Unknown(value) => value,
        }
    }
}
impl Serialize for FolderState {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
impl<'de> Deserialize<'de> for FolderState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Ok(match value.as_str() {
            "idle" => Self::Idle,
            "scanning" => Self::Scanning,
            "scan-waiting" => Self::ScanWaiting,
            "syncing" => Self::Syncing,
            "sync-waiting" => Self::SyncWaiting,
            "cleaning" => Self::Cleaning,
            "clean-waiting" => Self::CleanWaiting,
            "paused" => Self::Paused,
            "error" => Self::Error,
            _ => Self::Unknown(value),
        })
    }
}

/// A fresh folder synchronization snapshot, not a batch-completion receipt.
///
/// Missing state or counters remain unknown. Unknown state strings and other
/// upstream fields are preserved rather than silently converted to idle/zero.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderStatus {
    /// Reported activity state, if present.
    pub state: Option<FolderState>,
    /// Upstream state-change timestamp, without clock interpretation.
    pub state_changed: Option<String>,
    /// Bytes in the engine's global model, when reported.
    pub global_bytes: Option<u64>,
    /// Files in the engine's global model, when reported.
    pub global_files: Option<u64>,
    /// Directories in the global model, when reported.
    pub global_directories: Option<u64>,
    /// Deleted entries in the global model, when reported.
    pub global_deleted: Option<u64>,
    /// Bytes in the local indexed model, when reported.
    pub local_bytes: Option<u64>,
    /// Files in the local indexed model, when reported.
    pub local_files: Option<u64>,
    /// Directories in the local model, when reported.
    pub local_directories: Option<u64>,
    /// Deleted entries in the local model, when reported.
    pub local_deleted: Option<u64>,
    /// Bytes the engine reports as still needed, when supplied.
    pub need_bytes: Option<u64>,
    /// Files the engine reports as still needed, when supplied.
    pub need_files: Option<u64>,
    /// Directories still needed, when supplied.
    pub need_directories: Option<u64>,
    /// Deletions still needed, when supplied.
    pub need_deletes: Option<u64>,
    /// Reported pull-error count, when supplied.
    pub pull_errors: Option<u64>,
    /// Other upstream fields, omitted from ordinary debug output.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for FolderStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FolderStatus")
            .field("state", &self.state)
            .field("local_files", &self.local_files)
            .field("local_bytes", &self.local_bytes)
            .field("need_files", &self.need_files)
            .field("need_bytes", &self.need_bytes)
            .field("extra_field_count", &self.extra.len())
            .finish_non_exhaustive()
    }
}

/// One bounded page size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageSize(u16);

impl PageSize {
    /// Accept between 1 and 1000 items per page.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the size is outside 1 through 1,000.
    pub fn new(size: u16) -> Result<Self> {
        crate::internal::validate::page_size(size).map_err(|failure| {
            super::out_of_range(
                failure,
                crate::error::context!("PageSize::new", Validate, Some("size")),
            )
        })?;
        Ok(Self(size))
    }
    /// Return the requested items per page. A reply may contain fewer.
    pub fn get(self) -> u16 {
        self.0
    }
}

/// One-based pagination compatible with signed 32-bit engine offsets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListPage {
    pub(crate) number: u32,
    pub(crate) per_page: u16,
}

impl ListPage {
    /// Require a positive page and size whose product fits a signed 32-bit offset.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the page is zero, the size is outside 1 through 1,000, or the
    /// offset exceeds the native range.
    pub fn new(number: u32, per_page: u16) -> Result<Self> {
        crate::internal::validate::page_size(per_page).map_err(|failure| {
            super::out_of_range(
                failure,
                crate::error::context!("ListPage::new", Validate, Some("per_page")),
            )
        })?;
        crate::internal::validate::page_offset(number.into(), per_page.into()).map_err(
            |failure| crate::Error::InvalidInput {
                reason: failure.detail,
                issue: if number == 0 {
                    crate::InputIssue::OutOfRange
                } else {
                    crate::InputIssue::Overflow
                },
                context: crate::error::context!("ListPage::new", Validate, Some("number")),
            },
        )?;
        Ok(Self { number, per_page })
    }
    /// Return the one-based page number.
    pub fn number(self) -> u32 {
        self.number
    }
    /// Return the requested item count.
    pub fn per_page(self) -> u16 {
        self.per_page
    }
}

#[test]
fn pagination_rejects_zero_and_out_of_range_products() {
    assert_eq!(PageSize::new(1000).unwrap().get(), 1000);
    assert!(PageSize::new(0).is_err());
    assert!(PageSize::new(1001).is_err());
    let page = ListPage::new(i32::MAX as u32, 1).unwrap();
    assert_eq!((page.number(), page.per_page()), (i32::MAX as u32, 1));
    for (number, size) in [
        (0, 1),
        (1, 0),
        (1, 1001),
        (i32::MAX as u32, 2),
        (u32::MAX, 1000),
    ] {
        assert!(ListPage::new(number, size).is_err());
    }
}
