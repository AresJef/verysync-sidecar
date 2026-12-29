//! Read, transfer or change files on a selected volume.
//!
//! Start with [Client::files](crate::Client::files). Choose a [ResourceVolumeId]
//! from [FilesClient::resource_volumes] and build a [ResourcePath] using the
//! target system’s syntax. A synchronization folder ID selects version history
//! instead. Keep local destinations in the controller’s native path format.
//!
//! Use [FilesClient::download_file_and_verify] to publish a new file after
//! checking its digest. File transfers work without the `download` feature.
//! Before a destructive request, review collision policy and save needed data.
//! After an uncertain write, inspect both locations before acting again.
//!
//! See [file resources](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/file-resources.md),
//! [file transfers](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/file-transfers.md),
//! [file mutations](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/file-mutations.md),
//! [file history](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/file-history.md).
pub(crate) mod directory_creation;
pub(crate) mod file_history;
pub(crate) mod file_mutations;
pub(crate) mod file_transfers;

use crate::{Error, PathStyle, RelativeSubpath, Result};
use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::BTreeMap, fmt};

/// An opaque file-manager mount ID, distinct from a synchronization FolderId.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ResourceVolumeId(String);
impl ResourceVolumeId {
    /// Preserve one nonempty bounded mount ID; never accept path separators.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the identifier is empty, a dot component or contains separators
    /// or control characters. Returns `LimitExceeded` when input exceeds its size budget.
    pub fn parse(value: &str) -> Result<Self> {
        if value.len() > 1024 {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::IdentifierBytes,
                limit: 1024,
                context: crate::error::context!("ResourceVolumeId::parse", Validate, Some("value")),
            });
        }
        if value.is_empty()
            || matches!(value, "." | "..")
            || value
                .chars()
                .any(|c| c.is_control() || matches!(c, '/' | '\\'))
        {
            return Err(Error::InvalidInput {
                reason: "file-manager volume ID must be one bounded non-dot component",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("ResourceVolumeId::parse", Validate, Some("value")),
            });
        }
        Ok(Self(value.to_owned()))
    }
    /// Borrow the exact upstream mount identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl std::str::FromStr for ResourceVolumeId {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        Self::parse(value).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("ResourceVolumeId::from_str", Validate, Some("value")),
            )
        })
    }
}
impl fmt::Debug for ResourceVolumeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResourceVolumeId([REDACTED])")
    }
}
impl<'de> Deserialize<'de> for ResourceVolumeId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::parse(&String::deserialize(d)?)
            .map_err(|_| serde::de::Error::custom("invalid resource volume ID"))
    }
}
/// One logical mounted volume; its path may be a target filesystem path or a
/// storage-backend locator and is never interpreted using the controller's OS.
#[derive(Clone, Deserialize)]
pub struct ResourceVolume {
    /// Opaque file-manager ID, not a synchronization folder ID.
    pub id: ResourceVolumeId,
    /// Exact server-provided path/locator; private and untrusted.
    pub path: String,
    /// Actual display name, potentially private.
    pub name: String,
    /// Engine-provided backend category; unknown values remain intact.
    pub kind: String,
    /// Additional upstream fields, including backend-specific type information.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl fmt::Debug for ResourceVolume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceVolume").finish_non_exhaustive()
    }
}
/// A bounded logical path within one selected remote volume. It does not access
/// local files or infer target syntax from the controller's operating system.
#[derive(Clone)]
pub struct ResourcePath {
    pub(crate) volume: ResourceVolumeId,
    pub(crate) style: PathStyle,
    pub(crate) components: Vec<String>,
}
impl ResourcePath {
    /// Address the selected volume root in an explicitly selected target syntax.
    pub fn root(volume: ResourceVolumeId, style: PathStyle) -> Self {
        Self {
            volume,
            style,
            components: Vec::new(),
        }
    }
    /// Resolve a logical slash-delimited path using the selected target syntax.
    ///
    /// # Errors
    ///
    /// Returns `LimitExceeded` above 128 components or 4,096 bytes per component. Returns
    /// `InvalidInput` for a component incompatible with the target syntax.
    pub fn relative(
        volume: ResourceVolumeId,
        style: PathStyle,
        path: &RelativeSubpath,
    ) -> Result<Self> {
        let at_path = |error| {
            crate::core::validation_at(
                error,
                crate::error::context!("ResourcePath::relative", Validate, Some("path")),
            )
        };
        let logical = crate::selective::logical_target_path(path, style).map_err(at_path)?;
        logical
            .split('/')
            .try_fold(Self::root(volume, style), |parent, component| {
                parent.native_child(component).map_err(at_path)
            })
    }
    /// Append exactly one native target filename, preserving percent/Unicode
    /// characters. Windows separators, drive/stream syntax and invalid native
    /// filename characters are refused on Windows targets only.
    ///
    /// # Errors
    ///
    /// Returns `LimitExceeded` above 128 components or 4,096 bytes per component.
    pub fn child(self, name: &PathSegment) -> Result<Self> {
        self.native_child(name.as_str())
    }
    pub(crate) fn native_child(mut self, name: impl Into<String>) -> Result<Self> {
        let name = name.into();
        if name.len() > 4096 || self.components.len() >= 128 {
            let (resource, limit) = if name.len() > 4096 {
                (crate::LimitResource::PathBytes, 4096)
            } else {
                (crate::LimitResource::InputItems, 128)
            };
            return Err(Error::LimitExceeded {
                resource,
                limit,
                context: crate::error::context!("ResourcePath::child", Validate, Some("name")),
            });
        }
        let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
        let reserved_windows = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || ["COM", "LPT"].iter().any(|prefix| {
            stem.strip_prefix(prefix).is_some_and(|tail| {
                matches!(
                    tail,
                    "1" | "2"
                        | "3"
                        | "4"
                        | "5"
                        | "6"
                        | "7"
                        | "8"
                        | "9"
                        | "\u{b9}"
                        | "\u{b2}"
                        | "\u{b3}"
                )
            })
        });
        let invalid_windows = self.style == PathStyle::Windows
            && (name.chars().any(|c| {
                c.is_control() || matches!(c, '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
            }) || name.ends_with(['.', ' '])
                || reserved_windows);
        if name.is_empty()
            || matches!(name.as_str(), "." | "..")
            || name.contains('/')
            || name.contains('\0')
            || invalid_windows
        {
            return Err(Error::InvalidInput {
                reason: "resource path requires bounded non-dot target filename components",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("ResourcePath::child", Validate, Some("name")),
            });
        }
        self.components.push(name);
        Ok(self)
    }
    /// Return the logical parent, including the volume root for a direct child.
    /// A volume root has no parent; no native filesystem is accessed.
    pub fn parent(&self) -> Option<Self> {
        if self.components.is_empty() {
            return None;
        }
        let mut parent = self.clone();
        parent.components.pop();
        Some(parent)
    }
    /// Borrow the explicit mount ID without exposing a local filesystem path.
    pub fn volume(&self) -> &ResourceVolumeId {
        &self.volume
    }
    /// The explicitly selected remote native syntax.
    pub fn style(&self) -> PathStyle {
        self.style
    }
}
impl fmt::Debug for ResourcePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourcePath")
            .field("style", &self.style)
            .field("components", &self.components.len())
            .finish_non_exhaustive()
    }
}

/// Actual bounded resource metadata. Directory sizes/modes retain the upstream
/// numeric representation; returned paths/names are untrusted protocol data.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceInfo {
    /// Server-relative path, never automatically resolved on the caller's OS.
    pub path: String,
    /// Actual resource filename, potentially private.
    pub name: String,
    /// Native upstream size snapshot, not a completed transfer byte count.
    pub size: u64,
    /// Actual native mode bits reported by the engine.
    pub mode: u32,
    /// Engine timestamp string with its original precision and offset.
    pub modified: String,
    /// True for a directory; independent of whether an items list is present.
    pub is_dir: bool,
    /// Directory entries; missing/null is distinct from an observed empty list.
    pub items: Option<Vec<ResourceInfo>>,
    /// Inline text content, if the engine returned it within the response limit.
    pub content: Option<String>,
    /// Requested checksum values; absent is not an empty successful checksum.
    #[serde(default)]
    pub checksums: BTreeMap<String, String>,
    /// Additional metadata, potentially private.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}
impl ResourceInfo {
    pub(crate) fn is_regular_file(&self) -> bool {
        // The fixed engine reports Go os.FileMode, whose type bits differ from Unix modes.
        const TYPE_BITS: u32 =
            (1 << 31) | (1 << 27) | (1 << 26) | (1 << 25) | (1 << 24) | (1 << 21) | (1 << 19);
        !self.is_dir && self.mode & TYPE_BITS == 0
    }
}

impl fmt::Debug for ResourceInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceInfo")
            .field("is_dir", &self.is_dir)
            .field("size", &self.size)
            .field("items", &self.items.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

/// A file-content observation for a selected native resource.
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ResourceFileState {
    /// The reported regular file length and full SHA-256.
    Present {
        /// Length in bytes.
        bytes: u64,
        /// Digest of the complete file.
        sha256: [u8; 32],
    },
    /// No resource was observed at that exact path.
    Missing,
    /// A resource of a different kind occupied the path.
    OtherKind,
}
impl std::fmt::Debug for ResourceFileState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Present { bytes, .. } => f
                .debug_struct("Present")
                .field("bytes", bytes)
                .finish_non_exhaustive(),
            Self::Missing => f.write_str("Missing"),
            Self::OtherKind => f.write_str("OtherKind"),
        }
    }
}

/// Explicit native checksum request; MD5/SHA-1 are compatibility checksums, not
/// authentication or recommended cryptographic integrity mechanisms.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceChecksum {
    /// Native MD5 checksum.
    Md5,
    /// Native SHA-1 checksum.
    Sha1,
    /// Native SHA-256 checksum.
    Sha256,
    /// Native SHA-512 checksum.
    Sha512,
}
impl ResourceChecksum {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }
    pub(crate) fn hex_len(self) -> usize {
        match self {
            Self::Md5 => 32,
            Self::Sha1 => 40,
            Self::Sha256 => 64,
            Self::Sha512 => 128,
        }
    }
}

/// One bounded native image-preview response. Source image and response bytes
/// can be private; Debug exposes only the byte count.
#[derive(Clone)]
pub struct ResourcePreview {
    pub(crate) media_type: String,
    pub(crate) bytes: Vec<u8>,
}
impl ResourcePreview {
    /// Actual engine-provided image Content-Type, including retained parameters.
    pub fn media_type(&self) -> &str {
        &self.media_type
    }
    /// Inspect the complete bounded native preview bytes explicitly.
    pub fn body_bytes(&self) -> &[u8] {
        &self.bytes
    }
}
impl fmt::Debug for ResourcePreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourcePreview")
            .field("bytes", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

pub use crate::directory_creation::DirectoryCreationReport;
pub use crate::directory_creation::DirectoryTarget;
pub use crate::directory_creation::PathSegment;
pub use crate::file_history::ArchivedFileVersion;
pub use crate::file_history::AuditHistoryPage;
pub use crate::file_history::AuditHistoryResetOutcome;
pub use crate::file_history::AuditHistoryResetReport;
pub use crate::file_history::AuditHistoryRetention;
pub use crate::file_history::AuditHistorySettings;
pub use crate::file_history::AuditHistoryUpdate;
pub use crate::file_history::DirectoryVersionOrder;
pub use crate::file_history::ExternalVersioningCommand;
pub use crate::file_history::FileVersionRestore;
pub use crate::file_history::FileVersionRestoreReport;
pub use crate::file_history::FolderVersionHistory;
pub use crate::file_history::FolderVersioningConfiguration;
pub use crate::file_history::FolderVersioningPolicy;
pub use crate::file_history::FolderVersioningUpdate;
pub use crate::file_history::RestoreFileExpectation;
pub use crate::file_history::RestoreFileObservation;
pub use crate::file_history::VerifiedRestoreReport;
pub use crate::file_history::VerifiedRestoreSelection;
pub use crate::file_history::VersionArchiveLocation;
pub use crate::file_history::VersioningChangeReport;
pub use crate::file_history::VersioningTarget;
pub use crate::file_history::{ArchiveRemoteUri, AuditHistoryPolicy};
pub use crate::file_mutations::ResourceConflictPolicy;
pub use crate::file_mutations::ResourceDeleteScope;
pub use crate::file_mutations::ResourceMutation;
pub use crate::file_mutations::ResourceRelocationOutcome;
pub use crate::file_mutations::ResourceRelocationReport;
pub use crate::file_mutations::ResourceRemoval;
pub use crate::file_mutations::ResourceRemovalOutcome;
pub use crate::file_mutations::ResourceRemovalReport;
pub use crate::file_transfers::ResourceArchiveFormat;
pub use crate::file_transfers::ResourceByteRange;
pub use crate::file_transfers::ResourceDownload;
pub use crate::file_transfers::ResourceTransferOptions;
pub use crate::file_transfers::ResourceUpload;
pub use crate::file_transfers::ResourceUploadConflict;
pub use crate::file_transfers::VerifiedDownloadReport;
pub use crate::file_transfers::VerifiedUploadOutcome;
pub use crate::file_transfers::VerifiedUploadReport;
pub use crate::file_transfers::{ResumableDownloadOptions, VerifiedDownloadOptions};
pub use crate::file_transfers::{StagingAutoCleanup, StagingQuota};
pub use crate::managed::{discard_download_checkpoint, DownloadCheckpoint};

crate::internal::redact::private_debug!(FilesClient<'_>);

/// Borrow this handle from [Client::files](crate::Client::files).
///
/// Copies share the parent connection and its write lock with other handles
/// and client clones. Coordinate separately with independent connections and
/// external writers. Dropping the handle leaves the engine running.
#[derive(Clone, Copy)]
pub struct FilesClient<'a>(pub(crate) &'a crate::Client);

#[test]
fn relative_paths_report_target_rejections_at_the_public_path() -> Result<()> {
    let volume: ResourceVolumeId = "volume".parse()?;
    for name in [r"a\b", "NUL"] {
        let path = RelativeSubpath::parse(name)?;
        let error = ResourcePath::relative(volume.clone(), PathStyle::Windows, &path).unwrap_err();
        assert!(matches!(
            error,
            Error::InvalidInput {
                issue: crate::InputIssue::Format,
                ..
            }
        ));
        assert_eq!(error.location().entry(), "ResourcePath::relative");
        assert_eq!(error.location().parameter(), Some("path"));
    }
    let path = RelativeSubpath::parse(&["a"; 129].join("/"))?;
    let error = ResourcePath::relative(volume, PathStyle::Unix, &path).unwrap_err();
    assert!(matches!(
        error,
        Error::LimitExceeded {
            resource: crate::LimitResource::InputItems,
            limit: 128,
            ..
        }
    ));
    assert_eq!(error.location().entry(), "ResourcePath::relative");
    assert_eq!(error.location().parameter(), Some("path"));
    Ok(())
}
