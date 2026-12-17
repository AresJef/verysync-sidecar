//! Durable device removal with separate read-only verification.
use std::{
    fmt,
    time::{Duration, Instant},
};

use super::{
    control_identity::ReadOnlyControl, device_control::uncertain, Client, ConnectOptions,
    ControlIdentityObservation,
};
use crate::{
    operation_summary::{access_refused, operation_cause},
    ControlOperationReceipt, ControlOperationResult, ControlSubmission, DeviceId, DeviceRemoval,
    Error, FolderId, OperationCompletion, OperationDispatch, OperationNextStep,
    OperationObservation, OperationReply, OperationSummary, PreparedControlOperation, Result,
};

const EXPLICIT_REMOVAL: &str = "disconnect and remove device";

#[derive(Default)]
struct RemovalResponses {
    pause: Option<u16>,
    delete: Option<u16>,
}

/// Current registration state on the verified management device.
pub struct DeviceRemovalRecovery {
    /// Device identity and version observed when the read finished.
    pub identity: ControlIdentityObservation,
    /// Whether the exact remote ID was absent from the registration snapshot.
    pub configuration_absent: bool,
    /// Folder IDs still referring to the peer in that snapshot.
    pub remaining_folder_associations: Vec<FolderId>,
}

/// Observed registration facts, separate from the DELETE reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct DeviceRemovalEffect {
    /// Whether the selected peer was registered at readback.
    pub registration_present: Option<bool>,
    /// Number of folder references observed at the same readback.
    pub remaining_folder_associations: Option<usize>,
    /// Whether an earlier phase verified that the peer was disconnected.
    pub disconnection_observed: bool,
}

impl fmt::Debug for DeviceRemovalRecovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceRemovalRecovery")
            .field("identity", &self.identity)
            .field("configuration_absent", &self.configuration_absent)
            .field(
                "remaining_folder_count",
                &self.remaining_folder_associations.len(),
            )
            .finish_non_exhaustive()
    }
}

impl ControlOperationReceipt {
    /// Read the current registration and folder references on a trusted endpoint.
    ///
    /// Supply the endpoint and its credentials again. The original request
    /// status stays in the receipt. A peer with valid keys can register again.
    pub async fn observe_device_removal(
        &self,
        options: ConnectOptions,
    ) -> Result<DeviceRemovalRecovery> {
        let (peer, _) = self.device_removal_intent()?;
        let reader =
            ReadOnlyControl::connect(options, self.target_device_id(), self.version_fingerprint())
                .await?;
        let (identity, registration) = reader.device_registration(peer).await?;
        Ok(DeviceRemovalRecovery {
            identity,
            configuration_absent: registration.configuration_absent,
            remaining_folder_associations: registration.remaining_folder_associations,
        })
    }
}

impl ControlOperationResult<DeviceRemoval> {
    /// Read the original DELETE evidence and any available registration check.
    /// A later inspection can find that the same peer has registered again.
    pub fn operation_summary(&self) -> OperationSummary<'_, DeviceRemovalEffect> {
        let submission = self.receipt.submission();
        let acknowledged = matches!(submission, ControlSubmission::Acknowledged { .. });
        let readback = self.result.as_ref().ok();
        let error = self.result.as_ref().err();
        let progress = self.receipt.device_removal_progress();
        let disconnection_observed = progress.is_some_and(|phase| phase.disconnection_observed);
        let original_error = error.filter(|_| !acknowledged);
        let observation_error = error.filter(|_| acknowledged);
        let (dispatch, reply) = self.request_evidence(original_error);
        let denied = matches!(reply, OperationReply::HttpComplete { .. })
            && original_error.is_some_and(access_refused);
        let completion = match readback {
            Some(result)
                if result.configuration_absent
                    && result.remaining_folder_associations.is_empty() =>
            {
                OperationCompletion::Completed
            }
            Some(result) if result.configuration_absent || disconnection_observed => {
                OperationCompletion::PartiallyCompleted
            }
            Some(_) => OperationCompletion::GoalNotMet,
            None if disconnection_observed => OperationCompletion::PartiallyCompleted,
            None if dispatch == OperationDispatch::NotDispatched || denied => {
                OperationCompletion::GoalNotMet
            }
            None => OperationCompletion::Unconfirmed,
        };
        let next_step = if completion == OperationCompletion::Completed {
            OperationNextStep::Done
        } else if error.is_some_and(access_refused) {
            // A failed pause ends the operation before any later read. An acknowledged
            // pause may instead be followed by a refused read before DELETE.
            let pause_refused = progress.is_some_and(|phase| {
                phase.pause_request == Some(ControlSubmission::PossiblySubmitted)
                    && phase.pause_response_status.is_some()
            });
            if denied || pause_refused {
                OperationNextStep::CheckWriteAccess
            } else {
                OperationNextStep::CheckReadAccess
            }
        } else if error
            .is_some_and(|cause| matches!(operation_cause(cause), Error::IdentityMismatch { .. }))
        {
            OperationNextStep::VerifyTarget
        } else if readback.is_none() && dispatch != OperationDispatch::NotDispatched {
            OperationNextStep::ReadCurrentState
        } else {
            OperationNextStep::ReviewBeforeNewOperation
        };
        OperationSummary {
            dispatch,
            reply,
            completion,
            observation: if readback.is_some() || disconnection_observed {
                OperationObservation::CurrentState
            } else {
                OperationObservation::Unverified
            },
            effect: DeviceRemovalEffect {
                registration_present: readback.map(|result| !result.configuration_absent),
                remaining_folder_associations: readback
                    .map(|result| result.remaining_folder_associations.len()),
                disconnection_observed,
            },
            original_error,
            observation_error,
            persistence_error: None,
            next_step,
        }
    }
}

impl Client {
    fn prepare_peer_removal(
        &self,
        peer: &DeviceId,
        disconnect_timeout: Option<Duration>,
    ) -> Result<PreparedControlOperation> {
        let receipt = ControlOperationReceipt::for_device_removal(
            self.instance().device_id.clone(),
            &self.instance().version.version,
            peer.clone(),
            disconnect_timeout,
        )?;
        Ok(PreparedControlOperation {
            endpoint: self.endpoint().clone(),
            receipt,
        })
    }

    async fn run_device_removal(
        &self,
        receipt: &mut ControlOperationReceipt,
        save: &mut Option<crate::CheckpointSink<'_>>,
        started: Instant,
        responses: &mut RemovalResponses,
    ) -> Result<DeviceRemoval> {
        let (peer, timeout) = receipt.device_removal_intent()?;
        let peer = peer.clone();
        let deadline = timeout.map(removal_deadline).transpose()?;
        let run = async {
            super::save_checkpoint(save, receipt.clone()).await?;
            let _guard = self.connection.mutation_lock.lock().await;
            require_removal_time(deadline)?;
            self.observe_control_identity().await?;
            let previous = self.devices().get(&peer).await?;
            if let Some(deadline) = deadline {
                self.pause_for_recorded_removal(
                    &peer,
                    previous.paused,
                    receipt,
                    save,
                    deadline,
                    &mut responses.pause,
                )
                .await?;
            }

            let mut checkpoint = receipt.clone();
            checkpoint.note_submission(
                ControlSubmission::PossiblySubmitted,
                None,
                started.elapsed(),
            );
            super::save_checkpoint(save, checkpoint).await?;
            self.observe_control_identity().await?;
            if deadline.is_some() && !self.peer_disconnected(&peer).await? {
                return Err(Error::ConfigurationChanged);
            }
            require_removal_time(deadline)?;
            receipt.note_submission(
                ControlSubmission::PossiblySubmitted,
                None,
                started.elapsed(),
            );
            let status = self
                .submit_device_delete(&peer, &mut responses.delete)
                .await?;
            receipt.note_submission(
                ControlSubmission::Acknowledged { status },
                responses.delete,
                started.elapsed(),
            );
            let readback = async {
                self.system_status().await?;
                let state = self.device_registration_state(&peer).await?;
                self.observe_control_identity().await?;
                Ok(state.removal(previous))
            };
            readback
                .await
                .map_err(|source| uncertain("read back removed device", source))
        };
        if let Some(deadline) = deadline {
            tokio::time::timeout_at(deadline, run)
                .await
                .unwrap_or_else(|_| Err(removal_timeout()))
        } else {
            run.await
        }
    }

    async fn pause_for_recorded_removal(
        &self,
        peer: &DeviceId,
        already_paused: bool,
        receipt: &mut ControlOperationReceipt,
        save: &mut Option<crate::CheckpointSink<'_>>,
        deadline: tokio::time::Instant,
        pause_status: &mut Option<u16>,
    ) -> Result<()> {
        let mut progress =
            receipt
                .device_removal_progress()
                .ok_or(Error::InvalidConfiguration {
                    reason: "the operation receipt does not describe device removal",
                })?;
        if already_paused {
            progress.pause_request = None;
        } else {
            let mut checkpoint = receipt.clone();
            progress.pause_request = Some(ControlSubmission::PossiblySubmitted);
            checkpoint.note_device_removal_progress(progress);
            super::save_checkpoint(save, checkpoint).await?;
            self.observe_control_identity().await?;
            require_removal_time(Some(deadline))?;
            receipt.note_device_removal_progress(progress);
            let status = self.submit_peer_pause(peer, pause_status).await?;
            progress.pause_request = Some(ControlSubmission::Acknowledged { status });
            progress.pause_response_status = *pause_status;
            receipt.note_device_removal_progress(progress);
            if !self.devices().get(peer).await?.paused {
                return Err(Error::ManagedFailure {
                    reason: "peer pause was not observed before removal",
                });
            }
        }
        receipt.note_device_removal_progress(progress);
        loop {
            if self.peer_disconnected(peer).await? {
                progress.disconnection_observed = true;
                receipt.note_device_removal_progress(progress);
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn peer_disconnected(&self, peer: &DeviceId) -> Result<bool> {
        Ok(self
            .network()
            .connections()
            .await?
            .connections
            .get(peer)
            .is_some_and(|entry| !entry.connected))
    }
}
impl crate::devices::DevicesClient<'_> {
    /// Prepare one removal of this exact remote registration, without sending a request.
    pub fn prepare_removal(
        self,
        peer: &DeviceId,
        mode: crate::DeviceRemovalMode,
    ) -> Result<PreparedControlOperation> {
        self.0.prepare_peer_removal(
            peer,
            match mode {
                crate::DeviceRemovalMode::Direct => None,
                crate::DeviceRemovalMode::DisconnectFirst { timeout } => Some(timeout),
            },
        )
    }

    /// Remove this registration once. Only disconnect-first mode can pause
    /// the peer. A peer retaining valid keys can register again.
    pub async fn remove(
        self,
        peer: &DeviceId,
        mode: crate::DeviceRemovalMode,
        options: crate::OperationOptions,
    ) -> Result<DeviceRemoval> {
        let context = options.start()?;
        let operation = self.prepare_removal(peer, mode)?;
        self.execute_removal_in(operation, None, Some(&context))
            .await
            .result
    }

    /// Execute a prepared removal with an optional caller-owned durable checkpoint.
    ///
    /// Save the intent and then a conservative checkpoint before each write.
    /// An unsuccessful save prevents the next write. An earlier pause can
    /// still take effect. Save the returned receipt separately. The later
    /// saves hold the shared lock, so the callback must not start another
    /// mutation through this client or its clones.
    ///
    /// If the DELETE reply is lost, reopen the receipt and inspect the device
    /// before deciding whether any further action is needed.
    pub async fn execute_removal(
        self,
        operation: PreparedControlOperation,
        checkpoint: Option<crate::CheckpointSink<'_>>,
    ) -> ControlOperationResult<DeviceRemoval> {
        self.execute_removal_in(operation, checkpoint, None).await
    }

    async fn execute_removal_in(
        self,
        operation: PreparedControlOperation,
        mut checkpoint: Option<crate::CheckpointSink<'_>>,
        context: Option<&crate::operation_options::OperationContext>,
    ) -> ControlOperationResult<DeviceRemoval> {
        let started = Instant::now();
        let PreparedControlOperation {
            endpoint,
            mut receipt,
        } = operation;
        let staged = receipt
            .device_removal_intent()
            .is_ok_and(|(_, timeout)| timeout.is_some());
        let mut responses = RemovalResponses::default();
        let result = match self.0.require_prepared_control_target(&endpoint, &receipt) {
            Ok(()) => {
                let removal = self.0.run_device_removal(
                    &mut receipt,
                    &mut checkpoint,
                    started,
                    &mut responses,
                );
                match context {
                    Some(context) => context.wait(context.deadline, "remove peer", removal).await,
                    None => removal.await,
                }
            }
            Err(error) => Err(error),
        };
        let delete = match receipt.submission() {
            ControlSubmission::Prepared => ControlSubmission::NotSubmitted,
            state => state,
        };
        receipt.note_submission(delete, responses.delete, started.elapsed());
        if let Some(mut progress) = receipt.device_removal_progress() {
            if progress.pause_request == Some(ControlSubmission::Prepared) {
                progress.pause_request = Some(ControlSubmission::NotSubmitted);
            }
            progress.pause_response_status = responses.pause;
            receipt.note_device_removal_progress(progress);
        }
        let pause_may_have_applied = receipt.device_removal_progress().is_some_and(|progress| {
            matches!(
                progress.pause_request,
                Some(ControlSubmission::PossiblySubmitted | ControlSubmission::Acknowledged { .. })
            )
        });
        let result = result.map_err(|error| {
            if (staged
                || matches!(
                    error,
                    Error::Timeout { .. } | Error::OperationWaitCancelled { .. }
                ))
                && (delete != ControlSubmission::NotSubmitted || pause_may_have_applied)
                && !matches!(error, Error::MutationOutcomeUnknown { .. })
            {
                uncertain("complete device removal", error)
            } else {
                error
            }
        });
        ControlOperationResult { receipt, result }
    }
}

fn removal_deadline(timeout: Duration) -> Result<tokio::time::Instant> {
    tokio::runtime::Handle::try_current().map_err(|_| Error::InvalidConfiguration {
        reason: "explicit device disconnect/removal requires Tokio",
    })?;
    tokio::time::Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or(Error::InvalidConfiguration {
            reason: "device disconnect/removal deadline must be positive and representable",
        })
}

fn require_removal_time(deadline: Option<tokio::time::Instant>) -> Result<()> {
    if deadline.is_some_and(|entry| tokio::time::Instant::now() >= entry) {
        return Err(removal_timeout());
    }
    Ok(())
}

fn removal_timeout() -> Error {
    Error::Timeout {
        operation: EXPLICIT_REMOVAL,
    }
}
