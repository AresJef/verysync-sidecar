//! Shared native lifecycle calls for owned engines.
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

/// Accept a later exit of the same generation, retaining the first error otherwise.
pub fn confirmed_exit(
    report: verysync_sidecar::managed::ManagedShutdownReport,
) -> Result<ManagedExit> {
    report
        .confirmed_exit()
        .cloned()
        .map(Ok)
        .unwrap_or(report.original)
}

/// Use the full shutdown budget without sending another request.
pub async fn shutdown(core: &mut ManagedInstance) -> Result<ManagedExit> {
    core.shutdown(OperationOptions::new(Duration::from_secs(10)))
        .await
        .and_then(confirmed_exit)
}
