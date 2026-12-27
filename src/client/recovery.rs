//! Explicit potentially destructive recovery requests without write retries.
use super::{
    delivery::{
        delivery_resource_path, same_resource, BatchDiagnostics, DeliveryInputs, DeliveryLocations,
    },
    workflow_write_result, Client,
};
use crate::{
    operation_options::OperationContext, DeliveryEvidenceSource, DeliveryFile, DeliveryFileOutcome,
    DeliveryVerification, FolderConfig, FolderRecovery, FolderRecoveryReport, OperationCompletion,
    RecoveredFile, RecoveryReadback, ResourceFileState,
};
use crate::{
    Error, FolderId, MarkerRepairReport, MarkerRepairResult, OperationOptions, OperationPhase,
    ResourcePath, ResponseDiagnostic, Result, TargetPath,
};
use reqwest::Method;
use std::time::{Duration, SystemTime};
use tokio::time::Instant;

impl Client {
    async fn require_recovery_scope(
        &self,
        folder: &FolderId,
        initial: &FolderConfig,
        mount: &ResourcePath,
        generation: &str,
    ) -> Result<()> {
        let now = self.folders().get(folder).await?;
        if now.paused
            || now.path != initial.path
            || now.extra.get("type") != initial.extra.get("type")
            || now.extra.get("devices") != initial.extra.get("devices")
            || !same_resource(mount, &self.local_file_manager_base(&now.path).await?)
        {
            return Err(Error::StateChanged {
                kind: crate::ChangeKind::Configuration,
                context: crate::error::context!("FoldersClient::recover_and_verify", Observe),
            });
        }
        self.require_configuration_generation(generation).await
    }

    async fn recovery_readback(
        &self,
        recovery: &FolderRecovery<'_>,
        base: &ResourcePath,
        diagnostics: &BatchDiagnostics,
        context: &OperationContext,
        deadline: Instant,
    ) -> Result<RecoveryReadback> {
        match recovery {
            FolderRecovery::Override {
                batch, receivers, ..
            } => Ok(RecoveryReadback::Receivers(
                self.delivery_observation_round(
                    batch,
                    receivers,
                    DeliveryInputs {
                        witnesses: &[],
                        observed_since: SystemTime::now(),
                        locations: &DeliveryLocations::RECOVERY,
                    },
                    diagnostics,
                    context,
                    deadline,
                )
                .await?,
            )),
            FolderRecovery::Revert { files, .. } => {
                let mut observed = Vec::with_capacity(files.len());
                for (file_index, file) in files.iter().enumerate() {
                    let path = delivery_resource_path(base, file.components())?;
                    let (matches, error) = match self.files().resource_file_state(&path).await {
                        Ok(ResourceFileState::OtherKind) => (
                            None,
                            Some(Error::ResourceAlreadyExists {
                                context: crate::error::context!(
                                    "FoldersClient::recover_and_verify",
                                    Preflight
                                ),
                            }),
                        ),
                        Ok(state) => (Some(recovery_matches(state, file)), None),
                        Err(error) => (None, Some(diagnostics.error(error))),
                    };
                    observed.push(RecoveredFile {
                        file_index,
                        matches,
                        error,
                    });
                }
                Ok(RecoveryReadback::Local(observed))
            }
        }
    }

    async fn marker_resource(
        &self,
        id: &FolderId,
        expected: &TargetPath,
        generation: &str,
    ) -> Result<ResourcePath> {
        let folder = self.folders().get(id).await?;
        if folder.path.style() != expected.style()
            || folder.path.to_protocol()? != expected.to_protocol()?
        {
            return Err(Error::StateChanged {
                kind: crate::ChangeKind::Configuration,
                context: crate::error::context!("FoldersClient::repair_marker_and_verify", Observe),
            });
        }
        let marker = folder
            .extra
            .get("markerName")
            .and_then(serde_json::Value::as_str)
            .ok_or(Error::InvalidInput {
                reason: "the selected folder did not report its marker name",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "FoldersClient::repair_marker_and_verify",
                    Validate,
                    Some("expected_path")
                ),
            })?;
        let base = self.local_file_manager_base(&folder.path).await?;
        let directory = self.files().resource_info(&base).await?;
        if !directory.is_dir || directory.mode & (1 << 27) != 0 {
            return Err(Error::InvalidInput {
                reason: "the selected folder has no regular directory on its native mount",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "FoldersClient::repair_marker_and_verify",
                    Validate,
                    Some("expected_path")
                ),
            });
        }
        let resource = base.child(&crate::PathSegment::parse(marker)?)?;
        if self.system_status().await?.start_time.as_deref() != Some(generation) {
            return Err(Error::StateChanged {
                kind: crate::ChangeKind::Configuration,
                context: crate::error::context!("FoldersClient::repair_marker_and_verify", Observe),
            });
        }
        Ok(resource)
    }

    async fn marker_directory_present(&self, path: &ResourcePath) -> Result<bool> {
        match self.files().resource_info(path).await {
            Ok(info) if info.is_dir && info.mode & (1 << 27) == 0 => Ok(true),
            Ok(_) => Err(Error::InvalidInput {
                reason: "a non-directory resource occupies the folder marker path",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "FoldersClient::repair_marker_and_verify",
                    Validate,
                    Some("expected_path")
                ),
            }),
            Err(Error::Http { response, .. }) if response.status() == 404 => Ok(false),
            Err(source) => Err(source),
        }
    }
    async fn request_recovery_action(
        &self,
        folder: &FolderId,
        mode: &'static str,
        route: &'static str,
        operation: &'static str,
    ) -> Result<()> {
        let _guard = self.connection.mutation_lock.lock().await;
        self.system_status().await?;
        let config = self.folders().get(folder).await?;
        if config.paused {
            return Err(Error::FolderPaused {
                id: folder.clone(),
                context: crate::error::context!("FoldersClient::recover_and_verify", Preflight),
            });
        }
        if config.extra.get("type").and_then(serde_json::Value::as_str) != Some(mode) {
            return Err(Error::PreconditionFailed {
                reason: "recovery request requires the corresponding verified folder mode",
                condition: crate::Precondition::IncompatibleState,
                context: crate::ErrorContext::request(operation, crate::ErrorStage::Preflight),
            });
        }
        let url = self
            .connection
            .management_url(route, &[("folder", folder.as_str())])?;
        let (status, bytes) = self
            .connection
            .request_bytes(operation, reqwest::Method::POST, url, None, true)
            .await?;
        validate_recovery_reply(operation, status, bytes).map(drop)
    }
}
impl crate::folders::FoldersClient<'_> {
    /// Request a whole-folder receive-only revert or send-only override once.
    /// Review the folder's role and keep copies of edits before confirming it.
    /// The engine may change files beyond those listed for verification. The
    /// report compares only the selected bytes, using the original namespace
    /// and explicit connections. It does not pause peers or replay recovery.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if operation setup fails validation. Inspect `Ok(report)` for the
    /// original result and subsequent evidence.
    /// Distinguish preflight failures and explicit refusals from a reported
    /// [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown) after dispatch.
    pub async fn recover_and_verify(
        self,
        expected_path: &TargetPath,
        recovery: FolderRecovery<'_>,
        options: OperationOptions,
    ) -> Result<FolderRecoveryReport> {
        crate::error::at_entry!("FoldersClient::recover_and_verify", async move {
            const RECOVER: &str = "request selected native folder recovery";
            const VERIFY: &str = "verify selected recovered folder files";
            let (folder, files, mode, route) = match &recovery {
                FolderRecovery::Revert { folder, files } => {
                    (*folder, *files, "receiveonly", "rest/db/revert")
                }
                FolderRecovery::Override { batch, .. } => {
                    self.0.require_delivery_source(batch)?;
                    (
                        &batch.folder,
                        batch.files.as_slice(),
                        "sendonly",
                        "rest/db/override",
                    )
                }
            };
            crate::folders::validate_write_id(folder, crate::error::context!("FoldersClient::recover_and_verify", Validate, Some("recovery")))?;
            crate::delivery::validate_delivery_files(files, crate::error::context!("FoldersClient::recover_and_verify", Validate, Some("recovery")))?;
            let context = options.start()?;
            let url = self
                .0
                .connection
                .management_url(route, &[("folder", folder.as_str())])?;
            let mut guard = None;
            let mut write = Default::default();
            let diagnostics = BatchDiagnostics::new();
            let mut before = None;
            let mut selected = None;
            let attempted = context.dispatch_write(self.0, &mut guard, RECOVER, async {
                let generation = self.0.system_status().await?.into_generation().ok_or(Error::InvalidResponse{issue:crate::ResponseIssue::MissingGeneration,response:None,source:None,operation:"read engine generation",context:crate::error::context!("FoldersClient::recover_and_verify",Receive)})?;
                let config = self.get(folder).await?;
                if config.paused {
                    return Err(Error::FolderPaused { id: folder.clone(), context:crate::error::context!("FoldersClient::recover_and_verify",Preflight) });
                }
                if config.extra.get("type").and_then(serde_json::Value::as_str) != Some(mode)
                    || config.path.style() != expected_path.style()
                    || config.path.to_protocol()? != expected_path.to_protocol()?
                {
                    return Err(Error::StateChanged { kind:crate::ChangeKind::Configuration, context:crate::error::context!("FoldersClient::recover_and_verify",Observe) });
                }
                let base = self.0.local_file_manager_base(&config.path).await?;
                let round = self.0.recovery_readback(&recovery, &base, &diagnostics, &context, context.dispatch_deadline()).await?;
                let complete = round.completion() == OperationCompletion::Completed;
                let readable = recovery_readable(&round);
                before = Some(round);
                self.0.require_recovery_scope(folder, &config, &base, &generation).await?;
                if complete {
                    return Ok(None);
                }
                if !readable && !matches!(&recovery, FolderRecovery::Override { verification: DeliveryVerification::BestEffort, .. }) {
                    return Err(Error::InvalidInput { reason: "at least one selected file cannot be verified with the supplied access", issue:crate::InputIssue::Format, context:crate::error::context!("FoldersClient::recover_and_verify",Validate,Some("recovery")) });
                }
                if let FolderRecovery::Override { batch, .. } = &recovery {
                    let peers = config.extra.get("devices").and_then(serde_json::Value::as_array)
                        .ok_or(Error::InvalidInput { reason: "the selected authority folder has no observable peer list", issue:crate::InputIssue::Format, context:crate::error::context!("FoldersClient::recover_and_verify",Validate,Some("recovery")) })?;
                    if batch.targets.keys().any(|id| !peers.iter().any(|peer| peer["deviceID"].as_str() == Some(id.as_str()))) {
                        return Err(Error::StateChanged { kind:crate::ChangeKind::Configuration, context:crate::error::context!("FoldersClient::recover_and_verify",Observe) });
                    }
                    for file in files {
                        let path = delivery_resource_path(&base, file.components())?;
                        if !recovery_matches(self.0.files().resource_file_state(&path).await?, file) {
                            return Err(Error::InvalidInput { reason: "an authority file differs from the expected content", issue:crate::InputIssue::Format, context:crate::error::context!("FoldersClient::recover_and_verify",Validate,Some("recovery")) });
                        }
                    }
                    self.0.require_recovery_scope(folder, &config, &base, &generation).await?;
                }
                if Instant::now() >= context.dispatch_deadline() {
                    return Err(Error::Timeout { operation: RECOVER, source:None, context:crate::error::context!("FoldersClient::recover_and_verify",Receive) });
                }
                selected = Some((generation, config, base));
                let request = self.0.connection.authorized_request(Method::POST, url, None);
                let reply = self.0.connection.send_workflow_write(RECOVER, request, &context, &mut write, None).await?;
                validate_recovery_reply(RECOVER, reply.status, reply.body).map(Some)
            }).await;
            let original = diagnostics.write(workflow_write_result(RECOVER, write, attempted));
            let refused = write.response_complete
                && matches!(
                    original,
                    Err(Error::Authentication { .. } | Error::AccessDenied { .. })
                );
            let mut report = FolderRecoveryReport {
                write,
                original,
                before,
                current: None,
                observation_error: None,
            };
            if let Some((generation, config, base)) = selected.filter(|_| write.dispatched && !refused)
            {
                context.phase(OperationPhase::Verifying);
                report.observation_error = context
                    .wait(context.deadline, VERIFY, async {
                        loop {
                            self.0
                                .require_recovery_scope(folder, &config, &base, &generation)
                                .await?;
                            let round = self
                                .0
                                .recovery_readback(
                                    &recovery,
                                    &base,
                                    &diagnostics,
                                    &context,
                                    context.deadline,
                                )
                                .await?;
                            self.0
                                .require_recovery_scope(folder, &config, &base, &generation)
                                .await?;
                            let stop = round.completion() == OperationCompletion::Completed
                                || !recovery_readable(&round);
                            report.current = Some(round);
                            if stop {
                                return Ok(());
                            }
                            tokio::time::sleep(Duration::from_millis(300)).await;
                        }
                    })
                    .await
                    .err()
                    .map(|error| diagnostics.error(error));
            }
            drop(guard);
            context.phase(OperationPhase::Finished);
            Ok(report)
        }).await
    }

    /// Verify the exact folder path and its native local mount before asking
    /// VerySync to repair a missing marker. An existing marker requires no
    /// write. The report separates the marker directory from folder activity.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if operation setup fails validation. Inspect `Ok(report)` for the
    /// original result and subsequent evidence.
    /// Distinguish preflight failures and explicit refusals from a reported
    /// [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown) after dispatch.
    pub async fn repair_marker_and_verify(
        self,
        folder: &FolderId,
        expected_path: &TargetPath,
        options: OperationOptions,
    ) -> Result<MarkerRepairReport> {
        crate::error::at_entry!("FoldersClient::repair_marker_and_verify", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!(
                    "FoldersClient::repair_marker_and_verify",
                    Validate,
                    Some("folder")
                ),
            )?;
            const REPAIR: &str = "repair the selected folder marker";
            const CHECK: &str = "check the selected folder marker";
            let url = self
                .0
                .connection
                .management_url("rest/folder/marker/repair", &[("folder", folder.as_str())])?;
            let context = options.start()?;
            let mut write = Default::default();
            let mut scope = None;
            let mut guarded = None;
            let mut marker_present = None;
            let attempt = context
                .dispatch_write(self.0, &mut guarded, REPAIR, async {
                    let generation = self.0.system_status().await?.into_generation().ok_or(
                        Error::InvalidResponse {
                            issue: crate::ResponseIssue::MissingGeneration,
                            response: None,
                            source: None,
                            operation: "read engine generation",
                            context: crate::error::context!(
                                "FoldersClient::repair_marker_and_verify",
                                Receive
                            ),
                        },
                    )?;
                    let coordinate = self
                        .0
                        .marker_resource(folder, expected_path, &generation)
                        .await?;
                    let present = self.0.marker_directory_present(&coordinate).await?;
                    let current = self
                        .0
                        .marker_resource(folder, expected_path, &generation)
                        .await?;
                    if !same_resource(&coordinate, &current) {
                        return Err(Error::StateChanged {
                            kind: crate::ChangeKind::Configuration,
                            context: crate::error::context!(
                                "FoldersClient::repair_marker_and_verify",
                                Observe
                            ),
                        });
                    }
                    scope = Some((generation, coordinate));
                    if present {
                        marker_present = Some(true);
                        return Ok(None);
                    }
                    if Instant::now() >= context.dispatch_deadline() {
                        return Err(Error::Timeout {
                            operation: REPAIR,
                            source: None,
                            context: crate::error::context!(
                                "FoldersClient::repair_marker_and_verify",
                                Receive
                            ),
                        });
                    }
                    let request = self
                        .0
                        .connection
                        .authorized_request(Method::POST, url, None);
                    let response = self
                        .0
                        .connection
                        .send_workflow_write(REPAIR, request, &context, &mut write, None)
                        .await?;
                    decode_marker_reply(REPAIR, response.status, response.body).map(Some)
                })
                .await;
            let mut report = MarkerRepairReport {
                write,
                original: workflow_write_result(REPAIR, write, attempt),
                marker_present,
                folder_status: None,
                observation_error: None,
                status_error: None,
            };
            let refused = write.response_complete
                && matches!(
                    report.original,
                    Err(Error::Authentication { .. } | Error::AccessDenied { .. })
                );
            if let Some((generation, coordinate)) =
                scope.filter(|_| !refused && (write.dispatched || marker_present == Some(true)))
            {
                context.phase(OperationPhase::Verifying);
                if write.dispatched {
                    let observed = context
                        .wait(context.deadline, CHECK, async {
                            let before = self
                                .0
                                .marker_resource(folder, expected_path, &generation)
                                .await?;
                            if !same_resource(&coordinate, &before) {
                                return Err(Error::StateChanged {
                                    kind: crate::ChangeKind::Configuration,
                                    context: crate::error::context!(
                                        "FoldersClient::repair_marker_and_verify",
                                        Observe
                                    ),
                                });
                            }
                            let present = self.0.marker_directory_present(&coordinate).await?;
                            let after = self
                                .0
                                .marker_resource(folder, expected_path, &generation)
                                .await?;
                            if !same_resource(&coordinate, &after) {
                                return Err(Error::StateChanged {
                                    kind: crate::ChangeKind::Configuration,
                                    context: crate::error::context!(
                                        "FoldersClient::repair_marker_and_verify",
                                        Observe
                                    ),
                                });
                            }
                            Ok(present)
                        })
                        .await;
                    match observed {
                        Ok(present) => report.marker_present = Some(present),
                        Err(source) => report.observation_error = Some(source),
                    }
                }
                if report.marker_present.is_some() {
                    let observed = context
                        .wait(
                            context.deadline,
                            "observe the selected folder activity",
                            async {
                                let status = self.status(folder).await?;
                                let current = self
                                    .0
                                    .marker_resource(folder, expected_path, &generation)
                                    .await?;
                                if !same_resource(&coordinate, &current) {
                                    return Err(Error::StateChanged {
                                        kind: crate::ChangeKind::Configuration,
                                        context: crate::error::context!(
                                            "FoldersClient::repair_marker_and_verify",
                                            Observe
                                        ),
                                    });
                                }
                                Ok(status)
                            },
                        )
                        .await;
                    match observed {
                        Ok(status) => report.folder_status = Some(status),
                        Err(source) => report.status_error = Some(source),
                    }
                }
            }
            drop(guarded);
            context.phase(OperationPhase::Finished);
            Ok(report)
        })
        .await
    }

    /// Request receive-only local-change reversion once. This can overwrite
    /// edits. Unindexed local additions have a separate engine policy; this
    /// is not a filesystem reset. The fixed engine can restore RO-key
    /// deletions before this request. Ok acknowledges
    /// the request, not completion; observe actual files and local changes.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn request_revert_local_changes(self, folder: &FolderId) -> Result<()> {
        crate::error::at_entry!("FoldersClient::request_revert_local_changes", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!(
                    "FoldersClient::request_revert_local_changes",
                    Validate,
                    Some("folder")
                ),
            )?;
            self.0
                .request_recovery_action(
                    folder,
                    "receiveonly",
                    "rest/db/revert",
                    "request receive-only revert",
                )
                .await
        })
        .await
    }

    /// Request send-only authority override once. This can replace other peers'
    /// versions with the current local version. Ok is not peer completion.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn request_override_remote_changes(self, folder: &FolderId) -> Result<()> {
        crate::error::at_entry!(
            "FoldersClient::request_override_remote_changes",
            async move {
                crate::folders::validate_write_id(
                    folder,
                    crate::error::context!(
                        "FoldersClient::request_override_remote_changes",
                        Validate,
                        Some("folder")
                    ),
                )?;
                self.0
                    .request_recovery_action(
                        folder,
                        "sendonly",
                        "rest/db/override",
                        "request send-only override",
                    )
                    .await
            }
        )
        .await
    }

    /// Ask the engine to repair this configured folder's marker. The SDK never
    /// inspects, removes or creates paths itself. Inspect actual folder state
    /// afterward; a reported success is distinct from restored data/identity.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn request_marker_repair(self, folder: &FolderId) -> Result<MarkerRepairResult> {
        crate::error::at_entry!("FoldersClient::request_marker_repair", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!(
                    "FoldersClient::request_marker_repair",
                    Validate,
                    Some("folder")
                ),
            )?;
            let operation = "request folder marker repair";
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            self.get(folder).await?;
            let url = self
                .0
                .connection
                .management_url("rest/folder/marker/repair", &[("folder", folder.as_str())])?;
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(operation, reqwest::Method::POST, url, None, true)
                .await?;
            decode_marker_reply(operation, status, bytes)
        })
        .await
    }
}

fn decode_marker_reply(
    operation: &'static str,
    status: u16,
    bytes: Vec<u8>,
) -> Result<MarkerRepairResult> {
    let result: MarkerRepairResult =
        serde_json::from_slice(&bytes).map_err(|_| Error::MutationOutcomeUnknown {
            operation,
            source: Box::new(Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(status, &bytes)),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("Client::connect", Receive),
            }),
            context: crate::error::context!("FoldersClient::request_marker_repair", Dispatch),
        })?;
    if !result.success || !result.error.is_empty() {
        return Err(Error::MutationOutcomeUnknown {
            operation,
            source: Box::new(Error::Api {
                operation,
                response: ResponseDiagnostic::new(status, bytes),
                context: crate::error::context!("Client::connect", Receive),
            }),
            context: crate::error::context!("FoldersClient::request_marker_repair", Dispatch),
        });
    }
    Ok(result)
}

fn validate_recovery_reply(
    operation: &'static str,
    status: u16,
    bytes: Vec<u8>,
) -> Result<crate::ResponseReceipt> {
    if !bytes.is_empty() {
        return Err(Error::MutationOutcomeUnknown {
            operation,
            source: Box::new(Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(status, bytes)),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("Client::connect", Receive),
            }),
            context: crate::error::context!("FoldersClient::request_marker_repair", Dispatch),
        });
    }
    Ok(crate::ResponseReceipt::new(status, bytes))
}

fn recovery_matches(state: ResourceFileState, file: &DeliveryFile) -> bool {
    state
        == ResourceFileState::Present {
            bytes: file.bytes(),
            sha256: *file.sha256(),
        }
}

fn recovery_readable(readback: &RecoveryReadback) -> bool {
    match readback {
        RecoveryReadback::Local(files) => files.iter().all(|file| file.error.is_none()),
        RecoveryReadback::Receivers(report) => {
            report.observation_error.is_none()
                && report.recipients.values().all(|receiver| {
                    receiver.files.iter().all(|file| {
                        file.outcome != DeliveryFileOutcome::Conflicting
                            && file.evidence.iter().any(|record| {
                                record.source == DeliveryEvidenceSource::RecipientRead
                            })
                    })
                })
        }
    }
}

#[test]
fn recovery_nested_errors_share_remaining_bytes_with_write() -> Result<()> {
    let budget = BatchDiagnostics::new();
    for size in [4096; 15].into_iter().chain([4095, 1, 0]) {
        let error = budget.error(Error::MutationOutcomeUnknown {
            operation: "recover",
            source: Box::new(Error::InvalidResponse {
                operation: "read",
                response: Some(ResponseDiagnostic::new(
                    200,
                    vec![1; if size == 4095 { 4095 } else { 8192 }],
                )),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("Client::connect", Receive),
            }),
            context: crate::error::context!("FoldersClient::request_marker_repair", Dispatch),
        });
        let Error::MutationOutcomeUnknown { source, .. } = error else {
            panic!("missing wrapper")
        };
        let Error::InvalidResponse {
            response: Some(response),
            ..
        } = *source
        else {
            panic!("missing diagnostic")
        };
        assert_eq!(response.body_bytes().len(), size);
    }
    let ack = budget.write(Ok(Some(crate::ResponseReceipt::new(200, vec![2; 16]))))?;
    assert_eq!(ack.unwrap().body_bytes(), &[2; 16]);
    Ok(())
}
