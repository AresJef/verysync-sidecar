//! Shared native lifecycle calls for owned engines.
use std::time::Duration;
use verysync_sidecar::{managed::ManagedExit, ManagedInstance, OperationOptions, Result};

/// Require authenticated readiness after restarting the same program.
pub async fn restart(core: &mut ManagedInstance) -> Result<()> {
    restart_within(core, Duration::from_secs(30)).await
}

/// Require authenticated readiness within the caller's total restart budget.
pub async fn restart_within(core: &mut ManagedInstance, timeout: Duration) -> Result<()> {
    let report = core.restart(None, OperationOptions::new(timeout)).await?;
    assert!(
        report.transition.is_some(),
        "restart must reach authenticated readiness: timeout={timeout:?}, completion={:?}, shutdown.original={:?}, startup_error={:?}",
        report.completion(),
        report.shutdown.original,
        report.startup_error,
    );
    Ok(())
}

/// Accept a later exit of the same generation, retaining the first error otherwise.
pub fn confirmed_exit(
    report: verysync_sidecar::managed::ManagedShutdownReport,
) -> Result<ManagedExit> {
    confirmed_exit_stage("shutdown", report)
}

/// Identify pre-dispatch failures without inferring the route from the SDK error.
pub fn confirmed_exit_stage(
    stage: &'static str,
    report: verysync_sidecar::managed::ManagedShutdownReport,
) -> Result<ManagedExit> {
    if report.original.is_err() {
        let request = &report.request;
        eprintln!(
            "stage={stage} dispatched={} status={:?} response_complete={}",
            request.dispatched, request.status, request.response_complete
        );
    }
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
