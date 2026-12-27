//! Source-bound native Local-API index transport for the shared stream worker.
use super::{control::checked_control_response, LocalApiClient};
use crate::{Error, EventSource, RawMethod, RawRequest, RequestEffect, Result};

impl LocalApiClient {
    pub(crate) fn event_version_diagnostic(&self, version: &str) -> crate::VersionDiagnostic {
        self.connection.transport.version_diagnostic(version)
    }

    pub(crate) async fn index_event_wire(
        &self,
        source: &EventSource,
        since: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Result<Vec<crate::events::WireEvent>> {
        let EventSource::LocalIndex(filter) = source else {
            return Err(Error::InvalidInput {
                reason: "index-event request belongs to another native event source",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("Client::connect", Validate),
            });
        };
        let mut request = RawRequest::new(RawMethod::Get, ["events"], RequestEffect::ReadOnly)?
            .query("since", since.to_string())?
            .query("limit", limit.to_string())?
            .query("timeout", "0")?;
        if let Some(filter) = filter {
            request = request.query("events", filter.query_value())?;
        }
        // Shared stream head/batch checks identity and generation around reads.
        // This primitive preserves the distinct native code3001 classification.
        let response = checked_control_response(
            "read Local-API index events",
            self.send_raw(request).await?,
            false,
        )?;
        crate::events::decode_wire(
            "read bounded ordered Local-API index events",
            response.status,
            response.body,
            limit,
            max_bytes,
        )
    }
}
