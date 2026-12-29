//! Request shutdown once using the caller’s owner and deadline.
//! Keep the original result separate from a later exit observation. An elapsed
//! wait leaves shutdown uncertain and does not authorize another request.

use std::time::{Duration, Instant};
use verysync_sidecar::{
    managed::ManagedExit, managed::ManagedExitObservation, Error, ManagedInstance, Result,
};

pub struct ShutdownReport {
    pub original: Result<ManagedExit>,
    pub later: Option<Result<ManagedExitObservation>>,
}

pub async fn shutdown_once_observing_exit(
    owner: &mut ManagedInstance,
    first_wait: Duration,
    total_wait: Duration,
) -> ShutdownReport {
    let start = Instant::now();
    let generation = owner.control_generation();
    let timeout = match verysync_sidecar::NonZeroTimeout::new(first_wait.min(total_wait)) {
        Ok(timeout) => timeout,
        Err(error) => {
            return ShutdownReport {
                original: Err(error),
                later: None,
            }
        }
    };
    let original = owner
        .shutdown(verysync_sidecar::OperationOptions::new(timeout))
        .await
        .and_then(|report| report.original);
    let remaining = total_wait.saturating_sub(start.elapsed());
    let later = match &original {
        Err(Error::Timeout { .. } | Error::MutationOutcomeUnknown { .. })
            if !remaining.is_zero() =>
        {
            Some(match verysync_sidecar::NonZeroTimeout::new(remaining) {
                Ok(timeout) => owner.observe_control_exit(&generation, timeout).await,
                Err(error) => Err(error),
            })
        }
        _ => None,
    };
    ShutdownReport { original, later }
}
