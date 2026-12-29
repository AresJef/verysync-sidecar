//! Explicit directory creation in a selected VerySync namespace.

use crate::{
    Error, ManagementWriteEvidence, OperationCompletion, ResourcePath, Result, StorageTarget,
    TargetPath,
};

crate::internal::redact::private_debug!(DirectoryTarget<'_>);

/// Choose the namespace first. The same name can refer to different directories.
#[non_exhaustive]
pub enum DirectoryTarget<'a> {
    /// A file-manager volume and its exact relative directory.
    FileManager(&'a ResourcePath),
    /// An absolute path on the native directory picker and its local mount.
    NativePicker(&'a TargetPath),
    /// A specific Local Sync backend and the parent-relative name.
    LocalSync {
        /// Selected endpoint, including its explicit authentication when needed.
        endpoint: &'a StorageTarget,
        /// Parent directory in the backend's slash-separated namespace.
        parent: &'a crate::FolderScope,
        /// One directory name under that parent.
        name: &'a PathSegment,
    },
}

/// Original directory creation response and a separate directory check.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub struct DirectoryCreationReport {
    /// Dispatch and response evidence for the optional creation request.
    pub write: ManagementWriteEvidence,
    /// Original reply. No reply in a success means the directory already existed.
    pub original: Result<Option<crate::ResponseReceipt>>,
    /// Whether this exact directory existed before submission, if observable.
    pub existed_before: Option<bool>,
    /// Whether the exact directory is present in the original namespace.
    pub directory_present: Option<bool>,
    /// Why the selected directory could not be verified after submission.
    pub observation_error: Option<Error>,
}

impl DirectoryCreationReport {
    /// Classify the selected directory, independently of possible parent creation.
    pub fn completion(&self) -> OperationCompletion {
        match self.directory_present {
            Some(true) => OperationCompletion::Completed,
            Some(false) => OperationCompletion::GoalNotMet,
            None if !self.write.dispatched
                || (self.write.response_complete
                    && matches!(
                        self.original,
                        Err(Error::Authentication { .. }
                            | Error::AccessDenied { .. }
                            | Error::LicenseRequired { .. })
                    )) =>
            {
                OperationCompletion::GoalNotMet
            }
            None => OperationCompletion::Unconfirmed,
        }
    }
}

/// A single logical path component, preserving Unix backslashes.
#[non_exhaustive]
#[derive(Clone, Eq, PartialEq)]
pub struct PathSegment(String);
impl PathSegment {
    /// Validate a nonempty name without dot components or drive prefixes.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for empty names, dot components, drive prefixes,
    /// forward slashes or NUL. Returns `LimitExceeded` above the path byte limit.
    /// Unix filename characters such as backslash and newline are preserved.
    /// [ResourcePath::child] rejects control characters on [crate::PathStyle::Windows] targets.
    pub fn parse(value: &str) -> Result<Self> {
        crate::internal::validate::relative_subpath(value, crate::PathStyle::Unix).map_err(
            |failure| {
                crate::core::bounded_input(
                    failure,
                    crate::LimitResource::PathBytes,
                    crate::InputIssue::Format,
                    crate::error::context!("PathSegment::parse", Validate, Some("value")),
                )
            },
        )?;
        if value.contains('/') {
            return Err(Error::InvalidInput {
                reason: "directory name must be a single logical segment",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("PathSegment::parse", Validate, Some("value")),
            });
        }
        Ok(Self(value.to_owned()))
    }
    /// Borrow the original name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl std::fmt::Debug for PathSegment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PathSegment({})",
            crate::internal::redact::REDACTED_MARKER
        )
    }
}
impl<'a> DirectoryTarget<'a> {
    /// Select a directory under an explicit Local Sync parent.
    pub fn local_sync(
        endpoint: &'a crate::local_sync::StorageTarget,
        parent: &'a crate::folders::FolderScope,
        name: &'a PathSegment,
    ) -> Self {
        Self::LocalSync {
            endpoint,
            parent,
            name,
        }
    }
}
#[test]
fn logical_names_are_single_segments() {
    for bad in ["", ".", "..", "a/b", "a\0b", "C:report"] {
        assert!(PathSegment::parse(bad).is_err());
    }
    assert_eq!(PathSegment::parse(r"a\b").unwrap().as_str(), r"a\b");
}

#[test]
fn filename_controls_follow_the_resource_target_style() -> Result<()> {
    use crate::{files::ResourceVolumeId, PathStyle};

    let volume = ResourceVolumeId::parse("volume")?;
    for name in ["line\nbreak", "a\u{85}b"] {
        let segment = PathSegment::parse(name)?;
        assert_eq!(segment.as_str(), name);
        ResourcePath::root(volume.clone(), PathStyle::Unix).child(&segment)?;
        let windows = ResourcePath::root(volume.clone(), PathStyle::Windows);
        assert!(matches!(
            windows.child(&segment),
            Err(Error::InvalidInput { .. })
        ));
    }
    Ok(())
}

#[test]
fn local_sync_target_retains_typed_endpoint_parent_and_name() -> Result<()> {
    use crate::local_sync::{NativeTimeoutOverride, StorageBackend};
    let endpoint = StorageTarget::new(
        StorageBackend::Basic(TargetPath::remote(crate::PathStyle::Unix, "/data")?),
        1,
        NativeTimeoutOverride::NativeDefault,
    )?;
    let name = PathSegment::parse("reports")?;
    let scope = crate::FolderScope::Root;
    let target = DirectoryTarget::local_sync(&endpoint, &scope, &name);
    let DirectoryTarget::LocalSync {
        endpoint: selected,
        parent,
        name,
    } = target
    else {
        panic!("expected Local Sync target");
    };
    assert!(std::ptr::eq(&endpoint, selected));
    assert_eq!(parent.logical(), "");
    assert_eq!(name.as_str(), "reports");
    Ok(())
}
