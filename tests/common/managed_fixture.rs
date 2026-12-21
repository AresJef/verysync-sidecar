//! Shared private fixed-program selection for native public API cases.
use std::path::{Path, PathBuf};
use std::time::Duration;
use verysync_sidecar::{LocalProgram, ManagedOptions, ManagementEndpoint};
#[path = "env.rs"]
pub mod fixture_env;
pub use fixture_env::TestResult;
pub fn options(state: &Path) -> TestResult<ManagedOptions> {
    let path =
        std::env::var_os("VERYSYNC_TEST_BINARY").ok_or("explicit private program required")?;
    let hex = std::env::var("VERYSYNC_TEST_BINARY_SHA256")?;
    let digest = fixture_env::decode_sha256(&hex)?;
    #[cfg(unix)]
    let endpoint = ManagementEndpoint::unix_socket(state.join("gui.sock"))?;
    #[cfg(windows)]
    let endpoint = {
        let port = crate::test_net::allocate_ephemeral_port_excluding_default()?;
        ManagementEndpoint::http(&format!("http://127.0.0.1:{port}/"))?
    };
    Ok(ManagedOptions::new(
        LocalProgram::new(PathBuf::from(path))?.expected_sha256(digest),
        state,
        endpoint,
    )?
    .startup_timeout(Duration::from_secs(25))?)
}
