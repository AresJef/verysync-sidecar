//! Locate packaged helpers or the explicitly supplied native test suite.
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Directory containing the native fixture scripts.
pub fn directory() -> PathBuf {
    std::env::var_os("VERYSYNC_TEST_SCRIPTS_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/scripts"))
}

/// Explicit interpreter for witnesses that forbid ambient executables.
pub fn explicit_python() -> Option<OsString> {
    std::env::var_os("VERYSYNC_TEST_PYTHON").filter(|value| !value.is_empty())
}

/// Interpreter for helpers that permit a platform fallback.
pub fn python() -> OsString {
    explicit_python().unwrap_or_else(|| if cfg!(windows) { "python" } else { "python3" }.into())
}

// Service-specific environments carry private fixture dependencies.
/// Prefer the dedicated fixture environment when configured.
pub fn service_python(variable: &str) -> Option<OsString> {
    std::env::var_os(variable)
        .filter(|value| !value.is_empty())
        .or_else(explicit_python)
}
