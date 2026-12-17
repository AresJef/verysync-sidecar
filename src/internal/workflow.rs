use super::http::send_bounded_observing_headers;
use crate::{
    client::{checked_response, mutation_error},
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

pub(crate) async fn submit(
    operation: &'static str,
    request: reqwest::RequestBuilder,
    response_limit: usize,
    context: &crate::operation_options::OperationContext,
    evidence: &mut crate::ManagementWriteEvidence,
) -> Result<RawResponse> {
    evidence.dispatched = true;
    context.phase(crate::OperationPhase::Submitting);
    context.note_diagnostic_write(crate::OperationDiagnosticWrite::Management);
    let response =
        send_bounded_observing_headers(operation, request, true, response_limit, |status| {
            evidence.status = Some(status);
            context.note_diagnostic_response(status, false);
        })
        .await?;
    evidence.response_complete = true;
    context.note_diagnostic_response(response.status, true);
    checked_response(operation, response, true)
}

pub(crate) fn workflow_write_result<T>(
    operation: &'static str,
    evidence: crate::ManagementWriteEvidence,
    result: Result<T>,
) -> Result<T> {
    result.map_err(|source| {
        let uncertain = evidence.dispatched
            && matches!(
                source,
                Error::Timeout { .. } | Error::OperationWaitCancelled { .. }
            );
        mutation_error(operation, uncertain, source)
    })
}
