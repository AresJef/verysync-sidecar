//! Paths interpreted by the target instance, with no host-based guessing.

use std::path::{Path, PathBuf};

use crate::{Error, Result};

/// The filesystem syntax used by the target instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathStyle {
    /// Unix path syntax, including macOS and Linux.
    Unix,
    /// Windows path syntax.
    Windows,
}

/// A native local path or an explicitly described remote target path.
///
/// Use [`Self::local`] with a [`LocalAbsolutePath`]. It rejects dot components
/// (`.` and `..`) and NUL before construction. Conversion to protocol text can
/// still fail if the native path cannot be represented as UTF-8.
///
/// Use [`Self::remote`] with the target’s [`PathStyle`]. It preserves separators
/// and `..` without applying local filesystem rules. Check whether the selected
/// operation accepts a relative path. Neither constructor resolves symlinks.
#[derive(Clone, Eq, PartialEq)]
pub struct TargetPath(PathValue);
crate::internal::redact::private_debug!(TargetPath);

#[derive(Clone, Debug, Eq, PartialEq)]
enum PathValue {
    Local(PathBuf),
    Remote { style: PathStyle, value: String },
}

impl TargetPath {
    // Exercise downstream validation of previously stored paths independently of admission.
    #[cfg(test)]
    pub(super) fn stored_path(value: &str) -> Self {
        Self(PathValue::Local(value.into()))
    }

    /// Retain a local filesystem path without converting its native encoding.
    ///
    /// Conversion is checked only when [`Self::to_protocol`] is called. Use
    /// native `Path` operations such as `join` before constructing this value.
    pub fn local(path: LocalAbsolutePath) -> Self {
        Self(PathValue::Local(path.into_path_buf()))
    }

    /// Retain a remote path in the explicitly selected target's syntax.
    ///
    /// Empty strings and NUL characters are rejected. Other characters are
    /// preserved exactly; the target engine interprets them, including relative
    /// paths and separators. The library never infers the style from the host.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for an empty path or NUL and `LimitExceeded` above 32 KiB.
    pub fn remote(style: PathStyle, value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        validate_protocol_path(
            &value,
            crate::error::context!("TargetPath::remote", Validate, Some("value")),
        )?;
        Ok(Self(PathValue::Remote { style, value }))
    }

    /// The syntax of the stored path, using the host only for a native path.
    pub fn style(&self) -> PathStyle {
        match &self.0 {
            PathValue::Local(_) => {
                if cfg!(windows) {
                    PathStyle::Windows
                } else {
                    PathStyle::Unix
                }
            }
            PathValue::Remote { style, .. } => *style,
        }
    }

    /// Borrow the native path, if this value was created with [`Self::local`].
    ///
    /// A remote path has no native host representation and returns `None`.
    pub fn local_path(&self) -> Option<&Path> {
        match &self.0 {
            PathValue::Local(path) => Some(path),
            PathValue::Remote { .. } => None,
        }
    }

    /// Borrow an exact UTF-8 representation for the management protocol.
    ///
    /// Native paths with invalid UTF-8 or unpaired UTF-16 surrogates return
    /// [`Error::InvalidInput`]. No replacement characters are introduced.
    /// Empty paths and embedded NUL characters return [`Error::InvalidInput`].
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if conversion would lose native path data or produce an invalid
    /// protocol path.
    pub fn to_protocol(&self) -> Result<&str> {
        let value = match &self.0 {
            PathValue::Local(path) => path.to_str().ok_or(Error::InvalidInput {
                reason: "path encoding is not representable",
                issue: crate::InputIssue::Encoding,
                context: crate::error::context!("TargetPath::to_protocol", Validate),
            })?,
            PathValue::Remote { value, .. } => value,
        };
        validate_protocol_path(
            value,
            crate::error::context!("TargetPath::to_protocol", Validate),
        )?;
        Ok(value)
    }
}

fn validate_protocol_path(value: &str, context: crate::ErrorContext) -> Result<()> {
    if value.len() > crate::internal::limits::MAX_TARGET_PATH_BYTES {
        return Err(Error::LimitExceeded {
            resource: crate::LimitResource::PathBytes,
            limit: crate::internal::limits::MAX_TARGET_PATH_BYTES,
            context,
        });
    }
    if value.is_empty() {
        return Err(Error::InvalidInput {
            reason: "path must not be empty",
            issue: crate::InputIssue::Missing,
            context,
        });
    }
    if value.contains('\0') {
        return Err(Error::InvalidInput {
            reason: "NUL characters are not permitted",
            issue: crate::InputIssue::Forbidden,
            context,
        });
    }
    Ok(())
}

use crate::internal::{redact::REDACTED_MARKER, validate};

fn invalid_path(
    failure: validate::ValidationFailure,
    raw: &[u8],
    context: crate::ErrorContext,
) -> Error {
    let issue = if raw.is_empty() {
        crate::InputIssue::Missing
    } else if failure.limit.is_none() && raw.contains(&0) {
        crate::InputIssue::Forbidden
    } else {
        crate::InputIssue::Format
    };
    super::bounded_input(failure, crate::LimitResource::PathBytes, issue, context)
}

/// An absolute native path, validated without accessing the filesystem.
#[derive(Clone, Eq, PartialEq)]
pub struct LocalAbsolutePath(PathBuf);

impl LocalAbsolutePath {
    /// Validate and copy an absolute native path with a final file name.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the native path is relative or fails component validation.
    /// Returns `LimitExceeded` when input exceeds its size budget.
    pub fn parse(value: impl AsRef<Path>) -> Result<Self> {
        let path = value.as_ref();
        validate::local_absolute(path).map_err(|failure| {
            invalid_path(
                failure,
                path.as_os_str().as_encoded_bytes(),
                crate::error::context!("LocalAbsolutePath::parse", Validate, Some("value")),
            )
        })?;
        Ok(Self(path.to_owned()))
    }

    /// Validate an owned absolute path without copying its buffer.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the native path is relative or fails component validation.
    /// Returns `LimitExceeded` when input exceeds its size budget.
    pub fn new(path: PathBuf) -> Result<Self> {
        validate::local_absolute(&path).map_err(|failure| {
            invalid_path(
                failure,
                path.as_os_str().as_encoded_bytes(),
                crate::error::context!("LocalAbsolutePath::new", Validate, Some("path")),
            )
        })?;
        Ok(Self(path))
    }

    /// Borrow the original native path.
    pub fn as_path(&self) -> &Path {
        &self.0
    }
    /// Recover the original native path buffer.
    pub fn into_path_buf(self) -> PathBuf {
        self.0
    }
}

impl std::fmt::Debug for LocalAbsolutePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REDACTED_MARKER)
    }
}

/// A slash-delimited logical subpath with no implicit root.
#[derive(Clone, Eq, PartialEq)]
pub struct RelativeSubpath(String);

impl RelativeSubpath {
    /// Validate a nonempty relative path without drive prefixes or dot components.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the path is empty, rooted or contains a forbidden component.
    /// Returns `LimitExceeded` when input exceeds its size budget.
    pub fn parse(value: &str) -> Result<Self> {
        validate::relative_subpath(value, PathStyle::Unix).map_err(|failure| {
            invalid_path(
                failure,
                value.as_bytes(),
                crate::error::context!("RelativeSubpath::parse", Validate, Some("value")),
            )
        })?;
        Ok(Self(value.to_owned()))
    }

    /// Borrow the exact slash-delimited path.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for RelativeSubpath {
    type Err = crate::Error;
    fn from_str(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}

impl std::fmt::Debug for RelativeSubpath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REDACTED_MARKER)
    }
}

#[test]
fn absolute_and_logical_paths_validate_without_displaying_values() {
    let path = std::env::temp_dir().join("synthetic");
    let local = LocalAbsolutePath::new(path.clone()).unwrap();
    assert_eq!(local.as_path(), path);
    assert_eq!(format!("{local:?}"), REDACTED_MARKER);
    assert_eq!(
        LocalAbsolutePath::parse(&path).unwrap().into_path_buf(),
        path
    );
    assert!(LocalAbsolutePath::parse("relative").is_err());
    assert!(LocalAbsolutePath::new(path.join("..")).is_err());
    let relative = RelativeSubpath::parse(r"dir/a\b").unwrap();
    assert_eq!(relative.as_str(), r"dir/a\b");
    assert_eq!(format!("{relative:?}"), REDACTED_MARKER);
    for invalid in ["", "/a", "a/", "a//b", "a/./b", "..", "a\0b", "C:report"] {
        assert!(RelativeSubpath::parse(invalid).is_err());
    }
}
