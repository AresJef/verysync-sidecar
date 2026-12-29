//! Explicit endpoint-changing GUI writes without implicit endpoint discovery.

use std::time::Instant;

use super::{checked_response, send_bounded_with_status, Client};
use crate::control_operation::version_fingerprint;
use crate::{
    ControlOperationReceipt, ControlOperationResult, ControlSubmission, Error, GuiListenerConfig,
    GuiListenerPatch, GuiListenerUpdate, ManagementEndpoint, PreparedControlOperation, Result,
};

const CHANGE_LISTENER: &str = "change native GUI listener";

impl ControlOperationResult<GuiListenerUpdate> {
    /// Read the original PATCH separately from subsequent listener verification.
    /// Supply an explicit trusted endpoint to `receipt.observe_gui_listener`
    /// to check the stored fields. Reachability requires its own observation.
    pub fn operation_summary(&self) -> crate::OperationSummary<'_, ()> {
        use crate::{
            operation_summary::{access_refused, operation_cause},
            OperationCompletion, OperationDispatch, OperationNextStep, OperationObservation,
            OperationReply,
        };
        let original_error = self.result.as_ref().err();
        let (dispatch, reply) = self.request_evidence(original_error);
        let denied = matches!(reply, OperationReply::HttpComplete { .. })
            && original_error.is_some_and(access_refused);
        let next_step = if denied {
            OperationNextStep::CheckWriteAccess
        } else if original_error
            .is_some_and(|source| matches!(operation_cause(source), Error::IdentityMismatch { .. }))
        {
            OperationNextStep::VerifyTarget
        } else if dispatch == OperationDispatch::NotDispatched {
            OperationNextStep::ReviewBeforeNewOperation
        } else {
            OperationNextStep::ReadCurrentState
        };
        crate::OperationSummary {
            dispatch,
            reply,
            completion: if denied || dispatch == OperationDispatch::NotDispatched {
                OperationCompletion::GoalNotMet
            } else {
                OperationCompletion::Unconfirmed
            },
            observation: OperationObservation::Unverified,
            effect: (),
            original_error,
            observation_error: None,
            persistence_error: None,
            next_step,
        }
    }
}

impl Client {
    async fn execute_gui_listener_inner(
        &self,
        endpoint: &ManagementEndpoint,
        receipt: &mut ControlOperationReceipt,
        save: &mut Option<crate::CheckpointSink<'_>>,
        started: Instant,
        response_status: &mut Option<u16>,
    ) -> Result<GuiListenerUpdate> {
        if endpoint != self.endpoint() {
            return Err(Error::InvalidInput {
                reason: "the prepared listener change belongs to a different management address",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "AdminClient::execute_gui_listener_change",
                    Validate
                ),
            });
        }
        if receipt.target_device_id() != &self.instance.device_id {
            return Err(Error::IdentityMismatch {
                expected: receipt.target_device_id().clone(),
                actual: self.instance.device_id.clone(),
                context: crate::error::context!("AdminClient::execute_gui_listener_change", Verify),
            });
        }
        if receipt.version_fingerprint() != &version_fingerprint(&self.instance.version.version) {
            return Err(Error::InvalidInput {
                reason: "the prepared listener change belongs to a different engine version",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "AdminClient::execute_gui_listener_change",
                    Validate
                ),
            });
        }
        let patch = receipt.gui_listener_patch().map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!(
                    "AdminClient::execute_gui_listener_change",
                    Validate,
                    Some("operation")
                ),
            )
        })?;
        let body = patch.body(self.folder_path_style()?)?;
        super::save_checkpoint(save, receipt.clone()).await?;

        let _guard = self.connection.mutation_lock.lock().await;
        let previous = self.admin().gui_listener().await?;
        let mut checkpoint = receipt.clone();
        checkpoint.note_submission(
            ControlSubmission::PossiblySubmitted,
            None,
            started.elapsed(),
        );
        super::save_checkpoint(save, checkpoint).await?;
        let live_version = self.version().await?;
        if receipt.version_fingerprint() != &version_fingerprint(&live_version.version) {
            return Err(Error::InvalidInput {
                reason: "the engine version changed before the listener change was submitted",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "AdminClient::execute_gui_listener_change",
                    Validate
                ),
            });
        }
        self.system_status().await?;

        receipt.note_submission(
            ControlSubmission::PossiblySubmitted,
            None,
            started.elapsed(),
        );
        self.submit_gui_listener_patch(&patch, &body, previous, response_status)
            .await
    }

    pub(super) async fn submit_gui_listener_patch(
        &self,
        patch: &GuiListenerPatch,
        body: &serde_json::Value,
        previous_configuration: GuiListenerConfig,
        response_status: &mut Option<u16>,
    ) -> Result<GuiListenerUpdate> {
        let request = self.connection.authorized_request(
            reqwest::Method::PATCH,
            self.connection.management_url("rest/config/gui", &[])?,
            Some(body),
        );
        let response = send_bounded_with_status(
            CHANGE_LISTENER,
            request,
            true,
            self.connection.response_limit,
        )
        .await;
        let response = match response {
            Ok(response) => response,
            Err(failure) => {
                *response_status = failure.status;
                return Err(failure.error);
            }
        };
        *response_status = Some(response.status);
        let response = checked_response(CHANGE_LISTENER, response, true)?;
        Ok(GuiListenerUpdate {
            previous_configuration,
            acknowledgement: crate::ResponseReceipt::new(response.status, response.body),
            requested: patch.clone(),
        })
    }
}
impl crate::admin::AdminClient<'_> {
    /// Read stored GUI listener settings after checking this connection's identity.
    /// This is configuration evidence, not a certificate, bind or reachability test.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn gui_listener(self) -> Result<GuiListenerConfig> {
        crate::error::at_entry!("AdminClient::gui_listener", async move {
            self.0.system_status().await?;
            GuiListenerConfig::from_auth(
                self.gui_authentication().await?,
                self.0.folder_path_style()?,
            )
        })
        .await
    }

    /// Prepare a single-use listener change and its private intent receipt.
    ///
    /// Preparation is local. Execution checks the selected device again before
    /// sending. The bind setting is separate from any address used to reconnect.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the selected listener fields cannot be applied to this target.
    pub fn prepare_gui_listener_change(
        self,
        patch: &GuiListenerPatch,
    ) -> Result<PreparedControlOperation> {
        let receipt = ControlOperationReceipt::for_gui_listener(
            self.0.instance.device_id.clone(),
            &self.0.instance.version.version,
            patch,
            self.0.folder_path_style()?,
        )?;
        Ok(PreparedControlOperation {
            endpoint: self.0.endpoint().clone(),
            receipt,
        })
    }

    /// Execute a prepared listener change with caller-owned asynchronous storage.
    /// Pass `None` to skip checkpoint saves. With `Some(sink)`, retain the final receipt too.
    ///
    /// The callback saves the intent first and then a conservative checkpoint
    /// before dispatch. An error saving either checkpoint prevents the PATCH.
    /// Save only to application-owned storage. The write lock remains held
    /// during the second callback, so the callback should avoid starting an
    /// operation on this client or any of its clones. The caller saves the
    /// returned receipt separately. If the application exits during dispatch,
    /// reopen the checkpoint and observe the selected target.
    ///
    /// Inspect the returned result for preflight failures or explicit refusals.
    /// Preserve [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// if a submitted change could have taken effect.
    pub async fn execute_gui_listener_change(
        self,
        operation: PreparedControlOperation,
        mut checkpoint: Option<crate::CheckpointSink<'_>>,
    ) -> ControlOperationResult<GuiListenerUpdate> {
        crate::error::at_entry!("AdminClient::execute_gui_listener_change", async move {
            let started = Instant::now();
            let PreparedControlOperation {
                endpoint,
                mut receipt,
            } = operation;
            let mut response_status = None;
            let result = self
                .0
                .execute_gui_listener_inner(
                    &endpoint,
                    &mut receipt,
                    &mut checkpoint,
                    started,
                    &mut response_status,
                )
                .await;
            let submission = match &result {
                Ok(update) => ControlSubmission::Acknowledged {
                    status: update.acknowledgement.status(),
                },
                Err(_) if receipt.submission() == ControlSubmission::PossiblySubmitted => {
                    ControlSubmission::PossiblySubmitted
                }
                Err(_) => ControlSubmission::NotSubmitted,
            };
            receipt.note_submission(submission, response_status, started.elapsed());
            ControlOperationResult { receipt, result }
        })
        .await
    }
}
