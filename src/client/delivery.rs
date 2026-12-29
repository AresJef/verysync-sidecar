//! Read the selected delivery targets without starting or retrying transfers.

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use tokio::{task::JoinSet, time::Instant};

use super::{workflow_write_result, Client};
use crate::internal::limits::{MAX_BATCH_DIAGNOSTIC_TOTAL_BYTES, MAX_RESPONSE_DIAGNOSTIC_BYTES};
use crate::{
    delivery::reconcile_delivery, operation_options::OperationContext, DeliveryBatch,
    DeliveryEvidence, DeliveryEvidenceSource, DeliveryFileOutcome, DeliveryFileReport,
    DeliveryReceipt, DeliveryRecipientReport, DeliveryReport, DeliveryScanReport,
    DeliveryVerification, DeviceId, Error, FolderId, OperationCompletion, OperationOptions,
    OperationPhase, PathStyle, ResourceFileState, ResourcePath, ResponseDiagnostic, Result,
    TargetPath,
};

const RECEIVE: &str = "verify delivered files on the selected receiving instances";
const SCAN: &str = "request one scan of the selected source files";

pub(super) struct DeliveryInputs<'a> {
    pub(super) witnesses: &'a [DeliveryReceipt],
    pub(super) observed_since: SystemTime,
    pub(super) locations: &'static DeliveryLocations,
}

pub(super) struct DeliveryLocations {
    receivers: crate::ErrorLocation,
    witnesses: crate::ErrorLocation,
    since: crate::ErrorLocation,
}

impl DeliveryLocations {
    const fn new(
        entry: &'static str,
        receivers: &'static str,
        witnesses: &'static str,
        since: &'static str,
    ) -> Self {
        Self {
            receivers: crate::ErrorLocation::new(entry, Some(receivers)),
            witnesses: crate::ErrorLocation::new(entry, Some(witnesses)),
            since: crate::ErrorLocation::new(entry, Some(since)),
        }
    }
    const OBSERVE: Self = Self::new(
        "SyncClient::observe_delivery_batch",
        "receivers",
        "witnesses",
        "observed_since",
    );
    const SCAN: Self = Self::new(
        "SyncClient::scan_delivery_batch_and_verify",
        "receivers",
        "witnessed_before",
        "observed_since",
    );
    pub(super) const RECOVERY: Self = Self::new(
        "FoldersClient::recover_and_verify",
        "recovery",
        "recovery",
        "recovery",
    );
}

type ReceiverSnapshot = Result<Vec<Result<DeliveryReceipt>>>;

// One allowance spans every receiver, the initial observation and all
// verification rounds. A discarded round never replenishes the allowance.
#[derive(Clone)]
pub(super) struct BatchDiagnostics(Arc<Mutex<usize>>);

impl BatchDiagnostics {
    pub(super) fn new() -> Self {
        Self(Arc::new(Mutex::new(MAX_BATCH_DIAGNOSTIC_TOTAL_BYTES)))
    }

    fn capture(&self, response: &mut ResponseDiagnostic) {
        let body = response.body_bytes();
        let requested = body.len().min(MAX_RESPONSE_DIAGNOSTIC_BYTES);
        let retained = {
            let mut remaining = self
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let count = requested.min(*remaining);
            *remaining -= count;
            count
        };
        // Rebuild even a short prefix so no large backing allocation survives.
        response.retain(retained);
    }

    pub(super) fn error(&self, mut error: Error) -> Error {
        let mut cause = &mut error;
        while let Error::MutationOutcomeUnknown { source, .. }
        | Error::TlsCertificateRejected { source, .. } = cause
        {
            cause = source;
        }
        match cause {
            Error::Http { response, .. }
            | Error::Api { response, .. }
            | Error::InvalidResponse {
                response: Some(response),
                ..
            }
            | Error::AccessDenied { response, .. }
            | Error::LicenseRequired { response, .. }
            | Error::ShareKeyRejected { response, .. }
            | Error::OfficialAccountRejected { response, .. }
            | Error::UpgradeReleaseUnavailable { response, .. } => self.capture(response),
            _ => {}
        }
        error
    }

    pub(super) fn write(
        &self,
        result: Result<Option<crate::ResponseReceipt>>,
    ) -> Result<Option<crate::ResponseReceipt>> {
        result.map_err(|error| self.error(error))
    }
}

impl Client {
    async fn check_delivery_generation(&self, expected: &str) -> Result<()> {
        if self.system_status().await?.start_time.as_deref() != Some(expected) {
            return Err(Error::StateChanged {
                kind: crate::ChangeKind::Configuration,
                context: crate::error::context!("SyncClient::observe_delivery_batch", Observe),
            });
        }
        Ok(())
    }

    pub(super) async fn delivery_observation_round(
        &self,
        batch: &DeliveryBatch,
        receivers: &[&Client],
        inputs: DeliveryInputs<'_>,
        diagnostics: &BatchDiagnostics,
        context: &OperationContext,
        deadline: Instant,
    ) -> Result<DeliveryReport> {
        self.require_delivery_source(batch)?;
        let (witnesses, observed_since) = (inputs.witnesses, inputs.observed_since);
        let mut chosen = BTreeSet::new();
        for receiver in receivers {
            let device = &receiver.instance().device_id;
            if !batch.targets.contains_key(device) || !chosen.insert(device.clone()) {
                return Err(Error::invalid_input(
                    "each receiver connection must belong to one distinct selected device",
                    crate::ErrorContext::new(
                        &inputs.locations.receivers,
                        crate::ErrorStage::Validate,
                    ),
                ));
            }
        }
        let now = SystemTime::now();
        let slots = batch.targets.len() * batch.files.len();
        if witnesses.len() > slots * 4 {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::InputItems,
                limit: slots * 4,
                context: crate::ErrorContext::new(
                    &inputs.locations.witnesses,
                    crate::ErrorStage::Validate,
                ),
            });
        }
        if observed_since > now {
            return Err(Error::InvalidInput {
                reason: "the earliest observation cannot be in the future",
                issue: crate::InputIssue::OutOfRange,
                context: crate::ErrorContext::new(
                    &inputs.locations.since,
                    crate::ErrorStage::Validate,
                ),
            });
        }
        let mut report = DeliveryReport {
            batch_fingerprint: batch.fingerprint,
            recipients: batch
                .targets
                .keys()
                .map(|id| {
                    let files = (0..batch.files.len())
                        .map(|file_index| DeliveryFileReport {
                            file_index,
                            outcome: DeliveryFileOutcome::Unobserved,
                            evidence: Vec::new(),
                            read_error: None,
                        })
                        .collect();
                    (
                        id.clone(),
                        DeliveryRecipientReport {
                            source_progress: None,
                            files,
                            read_error: None,
                        },
                    )
                })
                .collect(),
            source_progress_error: None,
            observation_error: None,
        };
        for witness in witnesses {
            witness.validate_for(batch, |_| {
                crate::ErrorContext::new(&inputs.locations.witnesses, crate::ErrorStage::Validate)
            })?;
            if witness.started < observed_since || witness.finished > now {
                return Err(Error::invalid_input(
                    "a receiving witness falls outside the requested observation interval",
                    crate::ErrorContext::new(
                        &inputs.locations.witnesses,
                        crate::ErrorStage::Validate,
                    ),
                ));
            }
            let peer = report
                .recipients
                .get_mut(&witness.device)
                .ok_or_else(|| invalid("the witness device is outside the selected batch"))?;
            peer.files[witness.file].evidence.push(DeliveryEvidence {
                source: DeliveryEvidenceSource::CallerWitness,
                receipt: witness.clone(),
            });
        }
        context.phase(OperationPhase::Checking);
        // Admit the selected source before starting any receiver I/O.
        context
            .wait(
                deadline,
                "check the selected source of the delivery batch",
                async {
                    self.observe_control_identity().await?;
                    self.folders().get(&batch.folder).await?;
                    Ok(())
                },
            )
            .await?;
        let batch = Arc::new(batch.clone());
        let mut tasks = JoinSet::new();
        for receiver in receivers {
            let client = (*receiver).clone();
            let device = client.instance().device_id.clone();
            let batch = batch.clone();
            let diagnostics = diagnostics.clone();
            tasks.spawn(crate::error::at_entry!(
                "SyncClient::observe_delivery_batch",
                async move {
                    let observation = client
                        .read_delivery_target(&batch, &device, &diagnostics)
                        .await
                        .map_err(|error| diagnostics.error(error));
                    (device, observation)
                }
            ));
        }
        context.phase(OperationPhase::Verifying);
        let receiver_result = context.wait(deadline, RECEIVE, async {
            while let Some(task) = tasks.join_next().await {
                let (device, observation) = task.map_err(|source| {
                    Error::task_failed(
                        source,
                        crate::error::context!("SyncClient::observe_delivery_batch", Observe),
                    )
                })?;
                let peer = report
                    .recipients
                    .get_mut(&device)
                    .ok_or_else(|| invalid("a receiving result no longer belongs to the batch"))?;
                match observation {
                    Err(error) => peer.read_error = Some(error),
                    Ok(files) => {
                        for (file, read) in peer.files.iter_mut().zip(files) {
                            match read {
                                Ok(receipt) => file.evidence.push(DeliveryEvidence {
                                    source: DeliveryEvidenceSource::RecipientRead,
                                    receipt,
                                }),
                                Err(error) => file.read_error = Some(error),
                            }
                        }
                    }
                }
            }
            Ok(())
        });
        let source_result = context.wait(
            deadline,
            "read sender progress for the selected batch",
            async { self.sync().folder_completions(&batch.folder).await },
        );
        let (receiving, progress) = tokio::join!(receiver_result, source_result);
        // Dropping the scoped task set cancels outstanding HTTP reads only.
        drop(tasks);
        report.observation_error = receiving.err();
        match progress {
            Ok(mut snapshots) => {
                for (id, peer) in &mut report.recipients {
                    peer.source_progress = snapshots.remove(id);
                }
            }
            Err(error) => report.source_progress_error = Some(diagnostics.error(error)),
        }
        for peer in report.recipients.values_mut() {
            for file in &mut peer.files {
                file.outcome =
                    reconcile_delivery(&batch.files[file.file_index], &mut file.evidence);
            }
        }
        Ok(report)
    }

    pub(super) fn require_delivery_source(&self, batch: &DeliveryBatch) -> Result<()> {
        if self.instance().device_id != batch.source {
            return Err(Error::IdentityMismatch {
                expected: batch.source.clone(),
                actual: self.instance().device_id.clone(),
                context: crate::error::context!("SyncClient::observe_delivery_batch", Verify),
            });
        }
        Ok(())
    }

    async fn read_delivery_target(
        &self,
        batch: &DeliveryBatch,
        device: &DeviceId,
        diagnostics: &BatchDiagnostics,
    ) -> ReceiverSnapshot {
        let folder = batch
            .targets
            .get(device)
            .ok_or_else(|| invalid("the receiving connection does not belong to the batch"))?;
        self.observe_control_identity().await?;
        let start = self
            .system_status()
            .await?
            .into_generation()
            .ok_or_else(|| invalid("the receiving engine did not identify its start time"))?;
        let initial = self.delivery_folder_base(folder).await?;
        let mut records = Vec::with_capacity(batch.files.len());
        for (file, expected) in batch.files.iter().enumerate() {
            let read = async {
                let resource = delivery_resource_path(&initial, &expected.components)?;
                let started = SystemTime::now();
                let received = self.files().resource_file_state(&resource).await?;
                DeliveryReceipt::witnessed(
                    batch,
                    device.clone(),
                    file,
                    started,
                    SystemTime::now(),
                    received,
                )
            }
            .await;
            records.push(read.map_err(|error| diagnostics.error(error)));
        }
        let current = self.delivery_folder_base(folder).await?;
        self.observe_control_identity().await?;
        if self.system_status().await?.start_time.as_deref() != Some(&start)
            || !same_resource(&initial, &current)
        {
            return Err(Error::StateChanged {
                kind: crate::ChangeKind::Configuration,
                context: crate::error::context!("SyncClient::observe_delivery_batch", Observe),
            });
        }
        Ok(records)
    }

    pub(super) async fn delivery_folder_base(&self, folder: &FolderId) -> Result<ResourcePath> {
        let folder = self.folders().get(folder).await?;
        self.local_file_manager_base(&folder.path).await
    }

    pub(super) async fn local_file_manager_base(
        &self,
        path: &crate::TargetPath,
    ) -> Result<ResourcePath> {
        let style = path.style();
        let configured = native_path_parts(style, path.to_protocol()?)
            .ok_or_else(|| invalid("the folder path has no verified absolute local mount"))?;
        let volumes = self.files().resource_volumes().await?;
        let mut matching: Vec<_> = volumes
            .iter()
            .filter(|volume| volume.kind == "local")
            .filter_map(|volume| {
                let prefix = native_path_parts(style, &volume.path)?;
                configured
                    .strip_prefix(prefix.as_slice())
                    .map(|suffix| (volume, prefix.len(), suffix))
            })
            .collect();
        matching.sort_by_key(|(_, depth, _)| std::cmp::Reverse(*depth));
        let (volume, length, suffix) = matching
            .first()
            .ok_or_else(|| invalid("no local file-manager volume contains the selected folder"))?;
        if matching.get(1).is_some_and(|(_, depth, _)| depth == length) {
            return Err(invalid(
                "the file-manager mount for the selected folder is ambiguous",
            ));
        }
        suffix.iter().try_fold(
            ResourcePath::root(volume.id.clone(), style),
            |path, component| path.native_child(*component),
        )
    }
}
impl crate::sync::SyncClient<'_> {
    /// Read current progress and verify a fixed batch on each available
    /// receiving connection. Supply only explicitly authorized recipient
    /// clients. The SDK reads under the selected folder's native local volume.
    /// A trusted external receipt can supply evidence where direct reads are
    /// unavailable. The earliest observation time scopes this invocation.
    /// This operation performs one read round and never starts transfers.
    ///
    /// # Errors
    ///
    /// Invalid batch inputs, source identity or operation setup can fail the call.
    /// In `Ok(report)`, check each recipient and file for `read_error`. Missing
    /// access leaves a file unverified unless other qualified evidence covers it.
    pub async fn observe_delivery_batch(
        self,
        batch: &DeliveryBatch,
        receivers: &[&Client],
        witnesses: &[DeliveryReceipt],
        observed_since: SystemTime,
        options: OperationOptions,
    ) -> Result<DeliveryReport> {
        crate::error::at_entry!("SyncClient::observe_delivery_batch", async move {
            let context = options.start()?;
            let diagnostics = BatchDiagnostics::new();
            let observation = self
                .0
                .delivery_observation_round(
                    batch,
                    receivers,
                    DeliveryInputs {
                        witnesses,
                        observed_since,
                        locations: &DeliveryLocations::OBSERVE,
                    },
                    &diagnostics,
                    &context,
                    context.deadline,
                )
                .await;
            context.phase(OperationPhase::Finished);
            observation.map_err(|error| diagnostics.error(error))
        })
        .await
    }

    /// Request one scan at the source, then check the selected recipients'
    /// bytes. Set up the folder registrations and sharing before calling.
    /// This accepts at most 256 source paths. Existing native sharing rules
    /// govern delivery, including any recipients outside this batch.
    ///
    /// Strict verification requires usable read access to each receiver at
    /// admission. Best effort can proceed with missing read access. If the
    /// requested state already matches, the SDK can return without a scan.
    ///
    /// # Errors
    ///
    /// Returns an error for more than 256 files, invalid setup, failed source
    /// generation or initial batch checks, or an invalid scan path. In `Ok(report)`,
    /// strict admission can fail in `original` without dispatch. Check `write` and
    /// `observation_error` before acting on missing or conflicting evidence.
    pub async fn scan_delivery_batch_and_verify(
        self,
        batch: &DeliveryBatch,
        receivers: &[&Client],
        witnessed_before: &[DeliveryReceipt],
        observed_since: SystemTime,
        verification: DeliveryVerification,
        options: OperationOptions,
    ) -> Result<DeliveryScanReport> {
        crate::error::at_entry!("SyncClient::scan_delivery_batch_and_verify", async move {
            if batch.files.len() > 256 {
                return Err(Error::LimitExceeded {
                    resource: crate::LimitResource::InputItems,
                    limit: 256,
                    context: crate::error::context!(
                        "SyncClient::scan_delivery_batch_and_verify",
                        Validate,
                        Some("batch")
                    ),
                });
            }
            self.0.require_delivery_source(batch)?;
            let context = options.start()?;
            let diagnostics = BatchDiagnostics::new();
            let qualification = context.started
                + context
                    .deadline
                    .duration_since(context.started)
                    .mul_f64(1.0 / 3.0);
            let generation = context
                .wait(qualification, SCAN, async {
                    self.0
                        .system_status()
                        .await?
                        .into_generation()
                        .ok_or_else(|| {
                            crate::Error::invalid_input(
                                "the source did not report its start time",
                                crate::error::context!(
                                    "SyncClient::scan_delivery_batch_and_verify",
                                    Validate,
                                    Some("batch")
                                ),
                            )
                        })
                })
                .await
                .map_err(|error| diagnostics.error(error))?;
            let before = self
                .0
                .delivery_observation_round(
                    batch,
                    receivers,
                    DeliveryInputs {
                        witnesses: witnessed_before,
                        observed_since,
                        locations: &DeliveryLocations::SCAN,
                    },
                    &diagnostics,
                    &context,
                    qualification,
                )
                .await
                .map_err(|error| diagnostics.error(error))?;
            let mut report = DeliveryScanReport {
                verification,
                before,
                write: Default::default(),
                original: Ok(None),
                observed: None,
                observation_error: None,
            };
            if report.before.completion() == OperationCompletion::Completed {
                context.phase(OperationPhase::Finished);
                return Ok(report);
            }
            if verification == DeliveryVerification::RequireReceiverReads
                && !report.before.recipients.values().all(|receiver| {
                    receiver.files.iter().all(|file| {
                        file.outcome != DeliveryFileOutcome::Conflicting
                            && file
                                .evidence
                                .iter()
                                .any(|item| item.source == DeliveryEvidenceSource::RecipientRead)
                    })
                })
            {
                report.original = Err(crate::Error::invalid_input(
                    "at least one selected receiver cannot be verified with the supplied access",
                    crate::error::context!(
                        "SyncClient::scan_delivery_batch_and_verify",
                        Validate,
                        Some("receivers")
                    ),
                ));
                context.phase(OperationPhase::Finished);
                return Ok(report);
            }

            let style = self.0.folder_path_style()?;
            let separator = if style == PathStyle::Windows {
                "\\"
            } else {
                "/"
            };
            let paths = batch
                .files
                .iter()
                .map(|file| TargetPath::remote(style, file.components.join(separator)))
                .collect::<Result<Vec<_>>>()?;
            let query = self.0.scan_subpath_query(&batch.folder, &paths)?;
            let url = self.0.connection.management_url("rest/db/scan", &query)?;
            let dispatch = context.dispatch_deadline();
            let result = context
                .wait(dispatch, SCAN, async {
                    context.phase(OperationPhase::Checking);
                    let _guard = self.0.connection.mutation_lock.lock().await;
                    self.0.observe_control_identity().await?;
                    let folder = self.0.folders().get(&batch.folder).await?;
                    if folder.paused {
                        return Err(Error::ScanNotIdle {
                            context: crate::error::context!(
                                "SyncClient::scan_delivery_batch_and_verify",
                                Observe
                            ),
                        });
                    }
                    let peers = folder
                        .extra
                        .get("devices")
                        .and_then(serde_json::Value::as_array)
                        .ok_or_else(|| {
                            crate::Error::invalid_input(
                                "the selected folder did not report its device associations",
                                crate::error::context!(
                                    "SyncClient::scan_delivery_batch_and_verify",
                                    Validate,
                                    Some("batch")
                                ),
                            )
                        })?;
                    if !batch.targets.keys().all(|id| {
                        peers.iter().any(|peer| {
                            peer.get("deviceID").and_then(serde_json::Value::as_str)
                                == Some(id.as_str())
                        })
                    }) {
                        return Err(crate::Error::invalid_input(
                            "the source folder is not configured for every selected receiver",
                            crate::error::context!(
                                "SyncClient::scan_delivery_batch_and_verify",
                                Validate,
                                Some("batch")
                            ),
                        ));
                    }
                    let base = self.0.delivery_folder_base(&batch.folder).await?;
                    for file in &batch.files {
                        let path = delivery_resource_path(&base, &file.components)?;
                        let expected = ResourceFileState::Present {
                            bytes: file.bytes,
                            sha256: file.sha256,
                        };
                        if self.0.files().resource_file_state(&path).await? != expected {
                            return Err(crate::Error::invalid_input(
                                "a source file differs from the selected batch",
                                crate::error::context!(
                                    "SyncClient::scan_delivery_batch_and_verify",
                                    Validate,
                                    Some("batch")
                                ),
                            ));
                        }
                    }
                    let current = self.0.delivery_folder_base(&batch.folder).await?;
                    let current_folder = self.0.folders().get(&batch.folder).await?;
                    if !same_resource(&base, &current)
                        || current_folder.path != folder.path
                        || current_folder.paused
                        || current_folder.extra.get("devices") != folder.extra.get("devices")
                    {
                        return Err(Error::StateChanged {
                            kind: crate::ChangeKind::Configuration,
                            context: crate::error::context!(
                                "SyncClient::scan_delivery_batch_and_verify",
                                Observe
                            ),
                        });
                    }
                    self.0.check_delivery_generation(&generation).await?;
                    if Instant::now() >= dispatch {
                        return Err(Error::Timeout {
                            operation: SCAN,
                            source: None,
                            context: crate::error::context!(
                                "SyncClient::scan_delivery_batch_and_verify",
                                Receive
                            ),
                        });
                    }
                    let request =
                        self.0
                            .connection
                            .authorized_request(reqwest::Method::POST, url, None);
                    let reply = self
                        .0
                        .connection
                        .send_workflow_write(SCAN, request, &context, &mut report.write, None)
                        .await?;
                    Ok(Some(crate::ResponseReceipt::new(reply.status, reply.body)))
                })
                .await;
            report.original = diagnostics.write(workflow_write_result(SCAN, report.write, result));
            let refused = report.write.response_complete
                && matches!(
                    report.original,
                    Err(Error::Authentication { .. } | Error::AccessDenied { .. })
                );
            if report.write.dispatched && !refused && !receivers.is_empty() {
                let started = SystemTime::now();
                report.observation_error = context
                    .wait(context.deadline, RECEIVE, async {
                        loop {
                            self.0.check_delivery_generation(&generation).await?;
                            let latest = self
                                .0
                                .delivery_observation_round(
                                    batch,
                                    receivers,
                                    DeliveryInputs {
                                        witnesses: &[],
                                        observed_since: started,
                                        locations: &DeliveryLocations::SCAN,
                                    },
                                    &diagnostics,
                                    &context,
                                    context.deadline,
                                )
                                .await?;
                            self.0.check_delivery_generation(&generation).await?;
                            let checked = receivers.iter().all(|client| {
                                latest
                                    .recipients
                                    .get(&client.instance().device_id)
                                    .is_some_and(|peer| {
                                        peer.files.iter().all(|file| {
                                            file.outcome == DeliveryFileOutcome::Matched
                                        })
                                    })
                            });
                            let unavailable = latest.observation_error.is_some()
                                || latest.recipients.values().any(|recipient| {
                                    recipient.read_error.is_some()
                                        || recipient
                                            .files
                                            .iter()
                                            .any(|file| file.read_error.is_some())
                                });
                            report.observed = Some(latest);
                            if checked || unavailable {
                                return Ok(());
                            }
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    })
                    .await
                    .err()
                    .map(|error| diagnostics.error(error));
            }
            context.phase(OperationPhase::Finished);
            Ok(report)
        })
        .await
    }
}

pub(super) fn delivery_resource_path(
    base: &ResourcePath,
    components: &[String],
) -> Result<ResourcePath> {
    components
        .iter()
        .try_fold(base.clone(), |path, component| path.native_child(component))
}

pub(super) fn same_resource(first: &ResourcePath, second: &ResourcePath) -> bool {
    first.volume == second.volume
        && first.style == second.style
        && first.components == second.components
}

/// Only use an exact lexical mapping between two native absolute paths.
pub(super) fn native_path_parts(style: PathStyle, path: &str) -> Option<Vec<&str>> {
    let separator = |c| c == '/' || (style == PathStyle::Windows && c == '\\');
    let (prefix, path) = match style {
        PathStyle::Unix if !path.starts_with("//") => ("/", path.strip_prefix('/')?),
        PathStyle::Windows => match path.as_bytes() {
            [letter, b':', b'\\' | b'/', ..] if letter.is_ascii_alphabetic() => {
                (&path[..2], &path[3..])
            }
            [b'\\', b'\\', ..] if !path.starts_with(r"\\?\") && !path.starts_with(r"\\.\") => {
                ("UNC", &path[2..])
            }
            _ => return None,
        },
        _ => return None,
    };
    let mut parts = vec![prefix];
    let path = path.trim_end_matches(separator);
    if !path.is_empty() {
        for part in path.split(separator) {
            if part.is_empty() || matches!(part, "." | "..") {
                return None;
            }
            parts.push(part);
        }
    }
    if prefix == "UNC" && parts.len() < 3 {
        return None;
    }
    Some(parts)
}

fn invalid(reason: &'static str) -> Error {
    Error::InvalidInput {
        reason,
        issue: crate::InputIssue::Format,
        context: crate::ErrorContext::request("verify delivery", crate::ErrorStage::Validate),
    }
}

#[test]
fn concurrent_receivers_share_one_diagnostic_allowance() {
    let budget = BatchDiagnostics::new();
    let sizes = std::thread::scope(|scope| {
        let mut tasks = Vec::new();
        for _ in 0..8 {
            tasks.push(scope.spawn(|| {
                let mut total = 0;
                for _ in 0..16 {
                    let error = budget.error(Error::Http {
                        response: ResponseDiagnostic::new(503, vec![7; 8192]),
                        context: crate::error::context!(
                            "SyncClient::scan_delivery_batch_and_verify",
                            Receive
                        ),
                    });
                    let Error::Http { response, .. } = error else {
                        panic!("unexpected error")
                    };
                    assert_eq!(response.status(), 503);
                    assert!(response.body_bytes().len() <= 4096);
                    total += response.body_bytes().len();
                }
                total
            }));
        }
        tasks
            .into_iter()
            .map(|task| task.join().unwrap())
            .sum::<usize>()
    });
    assert_eq!(sizes, 65536);
    let mut last = ResponseDiagnostic::new(500, vec![1; 5000]);
    budget.capture(&mut last);
    assert!(last.body_bytes().is_empty());
}
