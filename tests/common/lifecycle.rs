//! Shared native lifecycle calls for cases that inspect the original outcome.
use std::time::Duration;
use verysync_sidecar::{managed::ManagedExit, ManagedInstance, OperationOptions, Result};

/// Require authenticated readiness after restarting the same program.
pub async fn restart(core: &mut ManagedInstance) -> Result<()> {
    core.restart(None, OperationOptions::new(Duration::from_secs(30)))
        .await?
        .transition
        .expect("restart must reach authenticated readiness");
    Ok(())
}

/// Preserve both shutdown errors and the original exit for case-specific assertions.
pub async fn shutdown(core: &mut ManagedInstance) -> Result<ManagedExit> {
    core.shutdown(OperationOptions::new(Duration::from_secs(10)))
        .await?
        .original
}
