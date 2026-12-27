use super::http::{send_bounded_observing_headers, ObservedHeaders};
use crate::{
    client::{checked_with_secrets, mutation_error},
    operation_options::OperationContext,
    Client, Error, RawResponse, Result,
};
use tokio::sync::MutexGuard;

impl OperationContext {
    /// Keep the caller's guard alive through its domain-specific read-back.
    /// A consumed future may skip submission or dispatch once, never replay.
    pub(crate) async fn dispatch_write<'a, T>(
        &self,
        client: &'a Client,
        guard: &mut Option<MutexGuard<'a, ()>>,
        operation: &'static str,
        work: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        self.wait(self.dispatch_deadline(), operation, async {
            self.phase(crate::OperationPhase::Checking);
            *guard = Some(client.acquire_mutation_guard().await);
            client.observe_control_identity().await?;
            work.await
        })
        .await
    }

    pub(crate) async fn verify_write<T>(
        &self,
        operation: &'static str,
        read: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        self.phase(crate::OperationPhase::Verifying);
        self.wait(self.deadline, operation, read).await
    }
}

// Dropping the submission future on cancellation still commits any observed
// headers to the caller-owned evidence outside OperationContext::wait.
struct Submission<'a> {
    observed: ObservedHeaders,
    evidence: &'a mut crate::ManagementWriteEvidence,
}

impl Drop for Submission<'_> {
    fn drop(&mut self) {
        (self.evidence.status, self.evidence.response_complete) = self.observed.snapshot();
    }
}

pub(crate) async fn submit(
    operation: &'static str,
    request: reqwest::RequestBuilder,
    response_limit: usize,
    context: &crate::operation_options::OperationContext,
    evidence: &mut crate::ManagementWriteEvidence,
    secrets: Option<&[&str]>,
) -> Result<RawResponse> {
    evidence.dispatched = true;
    context.phase(crate::OperationPhase::Submitting);
    context.note_diagnostic_write(crate::OperationDiagnosticWrite::Management);
    let submission = Submission {
        observed: ObservedHeaders::default(),
        evidence,
    };
    let response =
        send_bounded_observing_headers(operation, request, true, response_limit, |status| {
            submission.observed.observe_headers(status);
            context.note_diagnostic_response(status, false);
        })
        .await?;
    submission.observed.complete();
    context.note_diagnostic_response(response.status, true);
    checked_with_secrets(operation, response, true, secrets)
}

pub(crate) fn workflow_write_result<T>(
    operation: &'static str,
    evidence: crate::ManagementWriteEvidence,
    result: Result<T>,
) -> Result<T> {
    result.map_err(|source| {
        let uncertain = evidence.dispatched
            && matches!(source, Error::Timeout { .. } | Error::Cancelled { .. });
        let source = if uncertain {
            source.observed(evidence.status, evidence.response_complete)
        } else {
            source
        };
        mutation_error(operation, uncertain, source)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn completed_identity_read_does_not_supply_a_later_cancellation() -> Result<()> {
        let (cancel, signal) = tokio::sync::watch::channel(false);
        let context = crate::OperationOptions::new(crate::NonZeroTimeout::from_secs(5)?)
            .cancel_wait_on(signal)
            .start()?;
        let error = context
            .wait::<()>(context.deadline, "wait for submission", async {
                crate::internal::http::note_headers(200);
                crate::internal::http::note_complete();
                cancel.send_replace(true);
                std::future::pending().await
            })
            .await
            .unwrap_err();
        assert!(error.is_cancelled());
        assert_eq!(error.http_status(), None);
        assert_eq!(error.dispatch(), None);
        assert_eq!(error.reply(), None);
        Ok(())
    }

    #[tokio::test]
    async fn cancellation_retains_status_without_claiming_body_completion() {
        let mut evidence = crate::ManagementWriteEvidence::default();
        let context = crate::OperationOptions::new(
            crate::NonZeroTimeout::new(std::time::Duration::from_secs(5)).unwrap(),
        );
        let (cancel, signal) = tokio::sync::watch::channel(false);
        let context = context.cancel_wait_on(signal).start().unwrap();
        let result: Result<()> = context
            .wait(context.deadline, "test submission", async {
                let submission = Submission {
                    observed: ObservedHeaders::default(),
                    evidence: &mut evidence,
                };
                submission.observed.observe_headers(403);
                cancel.send(true).unwrap();
                std::future::pending().await
            })
            .await;
        assert!(matches!(result, Err(Error::Cancelled { .. })));
        assert_eq!(evidence.status, Some(403));
        assert!(!evidence.response_complete);
    }
}
