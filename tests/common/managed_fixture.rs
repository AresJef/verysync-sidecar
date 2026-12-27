//! Shared private fixed-program selection for native public API cases.
use std::path::{Path, PathBuf};
use std::time::Duration;
use verysync_sidecar::{LocalProgram, ManagedOptions};
#[path = "env.rs"]
pub mod fixture_env;
pub use fixture_env::TestResult;
pub fn options(state: &Path) -> TestResult<ManagedOptions> {
    let path =
        std::env::var_os("VERYSYNC_TEST_BINARY").ok_or("explicit private program required")?;
    let hex = std::env::var("VERYSYNC_TEST_BINARY_SHA256")?;
    let digest = fixture_env::decode_sha256(&hex)?;
    #[cfg(unix)]
    let target = verysync_sidecar::managed::ManagedBindTarget::UnixSocket {
        local_api: verysync_sidecar::managed::UnixLocalApiPolicy::Preserve,
    };
    #[cfg(windows)]
    let target = {
        let port = crate::test_net::allocate_ephemeral_port_excluding_default()?;
        let endpoint =
            verysync_sidecar::ManagementEndpoint::http(&format!("http://127.0.0.1:{port}/"))?;
        verysync_sidecar::managed::ManagedBindTarget::LoopbackHttp {
            endpoint: verysync_sidecar::managed::LoopbackEndpoint::new(endpoint)?,
            local_api: verysync_sidecar::managed::HttpLocalApiPolicy::Preserve,
        }
    };
    Ok(ManagedOptions::new(
        LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(PathBuf::from(
            path,
        ))?)
        .expected_sha256(digest),
        verysync_sidecar::LocalAbsolutePath::parse(state).unwrap(),
        target,
    )?
    .startup_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap()))
}
