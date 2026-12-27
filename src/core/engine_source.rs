//! Caller-selected local programs; construction performs no I/O or execution.

use std::path::{Path, PathBuf};

use crate::LocalAbsolutePath;

/// Explicit source selection. Constructing either value performs no I/O.
/// Official selection is metadata, not an implicit download/start request.
#[derive(Clone, Debug)]
pub enum EngineSource {
    /// An explicit absolute caller-provided local program.
    Local(LocalProgram),
    /// A verified fixed catalog identity for an explicitly chosen official asset.
    Official(Box<crate::OfficialProgram>),
}
impl From<crate::OfficialProgram> for EngineSource {
    fn from(program: crate::OfficialProgram) -> Self {
        Self::Official(Box::new(program))
    }
}
impl From<LocalProgram> for EngineSource {
    fn from(program: LocalProgram) -> Self {
        Self::Local(program)
    }
}

/// An explicit absolute path to a caller-provided official program.
///
/// This value neither downloads nor runs a program. Managed startup verifies its
/// actual SHA-256 and explicit version policy before configuring private state.
#[derive(Clone)]
pub struct LocalProgram {
    pub(crate) path: PathBuf,
    pub(crate) expected_sha256: Option<[u8; 32]>,
}
crate::internal::redact::private_debug!(LocalProgram);

impl LocalProgram {
    /// Select an absolute native executable path without accessing it.
    pub fn new(path: LocalAbsolutePath) -> Self {
        Self {
            path: path.into_path_buf(),
            expected_sha256: None,
        }
    }

    /// Require this exact executable SHA-256 before any program execution.
    pub fn expected_sha256(mut self, digest: [u8; 32]) -> Self {
        self.expected_sha256 = Some(digest);
        self
    }

    /// Borrow the exact caller-selected native path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Identity of the executable actually inspected during managed startup.
#[derive(Clone, Eq, PartialEq)]
pub struct ProgramInfo {
    /// The actual SHA-256 of the selected executable.
    pub sha256: [u8; 32],
    /// The actual checked CLI version, also matched to managed readiness.
    pub version: String,
}
crate::internal::redact::private_debug!(ProgramInfo);
