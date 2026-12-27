//! Shared native lifecycle calls for owned engines.
use std::time::Duration;
use verysync_sidecar::{
    managed::{ManagedExit, ManagedExitObservationOutcome},
    ManagedInstance, OperationOptions, Result,
};

/// Require authenticated readiness after restarting the same program.
///
/// # Errors
///
/// Returns an error if the managed restart request fails.
pub async fn restart(core: &mut ManagedInstance) -> Result<()> {
    restart_within(core, Duration::from_secs(30)).await
}

/// Require authenticated readiness within the caller's total restart budget.
///
/// # Errors
///
/// Returns an error if the managed restart request fails.
pub async fn restart_within(core: &mut ManagedInstance, timeout: Duration) -> Result<()> {
    let report = core
        .restart(
            None,
            OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(timeout).unwrap()),
        )
        .await?;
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
///
/// # Errors
///
/// Returns an error if shutdown fails and no later observation confirms exit.
pub fn confirmed_exit(
    report: verysync_sidecar::managed::ManagedShutdownReport,
) -> Result<ManagedExit> {
    confirmed_exit_stage("shutdown", report)
}

/// Identify pre-dispatch failures without inferring the route from the SDK error.
///
/// # Errors
///
/// Returns an error if shutdown fails and no later observation confirms exit.
pub fn confirmed_exit_stage(
    stage: &'static str,
    report: verysync_sidecar::managed::ManagedShutdownReport,
) -> Result<ManagedExit> {
    if report.original.is_err() {
        let request = &report.request;
        let later = match &report.later {
            None => "none",
            Some(Err(_)) => "error",
            Some(Ok(observation)) => match observation.outcome {
                ManagedExitObservationOutcome::Exited(_) => "exited",
                ManagedExitObservationOutcome::TimedOut => "timed_out",
                _ => "error",
            },
        };
        eprintln!(
            "stage={stage} dispatched={} status={:?} response_complete={} initial_limit_ms={} confirmed_exit={} later={later}",
            request.dispatched,
            request.status,
            request.response_complete,
            report.initial_limit.as_millis(),
            report.confirmed_exit().is_some(),
        );
    }
    report
        .confirmed_exit()
        .cloned()
        .map(Ok)
        .unwrap_or(report.original)
}

/// Use the full shutdown budget without sending another request.
///
/// # Errors
///
/// Returns an error if the shutdown request fails or exit remains unconfirmed.
pub async fn shutdown(core: &mut ManagedInstance) -> Result<ManagedExit> {
    shutdown_within(core, Duration::from_secs(20)).await
}

/// Reserve time for passive exit confirmation after the initial graceful wait.
///
/// # Errors
///
/// Returns an error if the shutdown request fails or exit remains unconfirmed.
pub async fn shutdown_within(core: &mut ManagedInstance, timeout: Duration) -> Result<ManagedExit> {
    core.shutdown(OperationOptions::new(
        verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
    ))
    .await
    .and_then(confirmed_exit)
}
