//! Authenticated native Local Sync control; no controller filesystem fallback.
use super::{mutation_error, Client};
use crate::local_sync::{invalid, GroupChange};
use crate::{
    CreateLocalSyncJob, Error, LocalSyncAction, LocalSyncActionResult, LocalSyncConfiguration,
    LocalSyncConflictResolution, LocalSyncHealth, LocalSyncHistory, LocalSyncJob, LocalSyncJobId,
    LocalSyncJobPatch, LocalSyncJobRemoval, LocalSyncJobUpdate, LocalSyncOperation,
    LocalSyncPreview, LocalSyncPreviewId, LocalSyncRun, LocalSyncRunId, LocalSyncSelection,
    LocalSyncSelectionSummary, LocalSyncStatus, ResponseDiagnostic, Result, StorageDirectory,
    StorageEntry, StorageProbe,
};
use crate::{LocalSyncControlReceipt, LocalSyncOperationControl, LocalSyncOperationId};
use serde::de::DeserializeOwned;

impl Client {
    pub(super) fn local_sync_creation_body(
        &self,
        options: &CreateLocalSyncJob,
    ) -> Result<serde_json::Value> {
        creation_body(options, self.folder_path_style()?)
    }

    pub(super) async fn local_sync_repair_snapshot(
        &self,
        expected: &LocalSyncJob,
    ) -> Result<LocalSyncJob> {
        let current = self.local_sync().job(&expected.job_id).await?;
        if value(&current)? != value(expected)? {
            return Err(invalid(
                "native repair configuration changed since the reviewed snapshot",
            ));
        }
        current.side_a.validate_target(self.folder_path_style()?)?;
        current.side_b.validate_target(self.folder_path_style()?)?;
        let status = self.local_sync().status(&expected.job_id).await?;
        if !matches!(status.state.as_str(), "idle" | "error") {
            return Err(invalid(
                "native repair requires a known quiescent operation state",
            ));
        }
        Ok(current)
    }

    pub(super) async fn local_sync_run_in_generation(
        &self,
        id: &LocalSyncJobId,
        expected_generation: Option<&[u8; 32]>,
    ) -> Result<LocalSyncRun> {
        let run: LocalSyncRun = self
            .local_sync_read_in_generation(
                "read Local Sync run",
                &["jobs", id.as_str(), "run"],
                &[],
                expected_generation,
            )
            .await?;
        if &run.job_id != id {
            return Err(invalid("native Local Sync run identity differs"));
        }
        Ok(run)
    }

    pub(super) async fn local_sync_run_results_in_generation(
        &self,
        id: &LocalSyncJobId,
        run: &LocalSyncRunId,
        page: crate::OffsetPage,
        expected_generation: Option<&[u8; 32]>,
    ) -> Result<Vec<LocalSyncActionResult>> {
        let offset = page.offset();
        let limit = page.limit().get();
        self.local_sync_read_in_generation(
            "page Local Sync run results",
            &["jobs", id.as_str(), "runs", run.as_str(), "results"],
            &[
                ("offset", &offset.to_string()),
                ("limit", &limit.to_string()),
            ],
            expected_generation,
        )
        .await
    }
    async fn local_sync_read<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        parts: &[&str],
        query: &[(&str, &str)],
    ) -> Result<T> {
        self.local_sync_read_in_generation(operation, parts, query, None)
            .await
    }

    async fn local_sync_read_in_generation<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        parts: &[&str],
        query: &[(&str, &str)],
        expected_generation: Option<&[u8; 32]>,
    ) -> Result<T> {
        let status = self.system_status().await?;
        if let Some(expected) = expected_generation {
            let actual = status
                .start_time
                .as_deref()
                .map(crate::control_operation::version_fingerprint);
            if actual.as_ref() != Some(expected) {
                return Err(invalid(
                    "the Local Sync engine generation changed during run observation",
                ));
            }
        }
        self.local_sync_request(operation, reqwest::Method::GET, parts, query, None, false)
            .await
    }
    async fn local_sync_json<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        method: reqwest::Method,
        parts: &[&str],
        query: &[(&str, &str)],
        body: Option<&serde_json::Value>,
        mutation: bool,
    ) -> Result<T> {
        self.system_status().await?;
        self.local_sync_request(operation, method, parts, query, body, mutation)
            .await
    }
    async fn local_sync_request<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        method: reqwest::Method,
        parts: &[&str],
        query: &[(&str, &str)],
        body: Option<&serde_json::Value>,
        mutation: bool,
    ) -> Result<T> {
        let url = self.local_sync_url(parts, query)?;
        let (status, bytes) = self
            .connection
            .request_bytes(operation, method, url, body, mutation)
            .await?;
        let run_route = parts.len() == 3 && parts[0] == "jobs" && parts[2] == "run";
        decode_local_sync_json(operation, status, bytes, mutation, run_route)
    }

    pub(super) fn local_sync_url(
        &self,
        parts: &[&str],
        query: &[(&str, &str)],
    ) -> Result<url::Url> {
        let mut url = self.connection.management_url("rest/localsync/", query)?;
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| invalid("Local Sync URL cannot hold components"))?;
            path.pop_if_empty();
            for part in parts {
                path.push(part);
            }
        }
        Ok(url)
    }
}
impl crate::sync::LocalSyncClient<'_> {
    /// Read one native Local Sync event response after an explicit sequence.
    /// Wait is 0..=55 seconds, separately bounded by the selected management
    /// deadline. Returned cursor/reset/missed flags are not normalized away.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn events(
        self,
        after: u64,
        wait: crate::LocalSyncEventWait,
    ) -> Result<crate::LocalSyncEventBatch> {
        crate::error::at_entry!("LocalSyncClient::events", async move {
            let wait_seconds = wait.wire().map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!("LocalSyncClient::events", Validate, Some("wait")),
                )
            })?;
            self.0
                .local_sync_read(
                    "read native Local Sync events",
                    &["events"],
                    &[
                        ("after", &after.to_string()),
                        ("wait", &wait_seconds.to_string()),
                    ],
                )
                .await
        })
        .await
    }

    /// Read actual native Local Sync availability, independent of entitlement or
    /// evidence for an individual storage protocol.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn health(self) -> Result<LocalSyncHealth> {
        crate::error::at_entry!("LocalSyncClient::health", async move {
            self.0
                .local_sync_read("read Local Sync health", &["health"], &[])
                .await
        })
        .await
    }

    /// Read the complete native configuration without changing jobs or schedules.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn configuration(self) -> Result<LocalSyncConfiguration> {
        crate::error::at_entry!("LocalSyncClient::configuration", async move {
            self.0
                .local_sync_read("read Local Sync configuration", &["config"], &[])
                .await
        })
        .await
    }

    /// Read the actual complete job list. A missing/malformed list is an error.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn jobs(self) -> Result<Vec<LocalSyncJob>> {
        crate::error::at_entry!("LocalSyncClient::jobs", async move {
            self.0
                .local_sync_read("read Local Sync jobs", &["jobs"], &[])
                .await
        })
        .await
    }

    /// Read all actual native job states, retaining unknown states and unassigned
    /// operation identities. This observation starts no job.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn statuses(self) -> Result<Vec<LocalSyncStatus>> {
        crate::error::at_entry!("LocalSyncClient::statuses", async move {
            self.0
                .local_sync_read("read all Local Sync job states", &["status"], &[])
                .await
        })
        .await
    }

    /// Read one exact opaque registration without addressing a P2P folder ID.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn job(self, id: &LocalSyncJobId) -> Result<LocalSyncJob> {
        crate::error::at_entry!("LocalSyncClient::job", async move {
            let job: LocalSyncJob = self
                .0
                .local_sync_read("read Local Sync job", &["jobs", id.as_str()], &[])
                .await?;
            if &job.job_id != id {
                return Err(invalid("native Local Sync job identity differs"));
            }
            Ok(job)
        })
        .await
    }

    /// Register both explicit endpoints. Automatic triggers default off; explicit
    /// startup/watch/schedule choices can cause native writes. On any uncertain
    /// write, reconcile the job list; the SDK never retries creation.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn create_job(self, options: &CreateLocalSyncJob) -> Result<LocalSyncJob> {
        crate::error::at_entry!("LocalSyncClient::create_job", async move {
            let style = self.0.folder_path_style()?;
            let body = creation_body(options, style).map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "LocalSyncClient::create_job",
                        Validate,
                        Some("options")
                    ),
                )
            })?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            let operation = "create Local Sync job";
            let job: LocalSyncJob = self
                .0
                .local_sync_json(
                    operation,
                    reqwest::Method::POST,
                    &["jobs"],
                    &[],
                    Some(&body),
                    true,
                )
                .await?;
            let observed = self
                .job(&job.job_id)
                .await
                .map_err(|e| unknown(operation, e))?;
            if !requested_subset(&body, &value(&observed).map_err(|e| unknown(operation, e))?) {
                return Err(unknown(
                    operation,
                    invalid("created Local Sync settings differ from the request"),
                ));
            }
            Ok(observed)
        })
        .await
    }

    /// Replace selected native job settings in a freshly read full object,
    /// preserving unselected endpoint credentials and unknown options. This
    /// is serialized for clones, but does not lock other management writers.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn update_job(
        self,
        id: &LocalSyncJobId,
        patch: &LocalSyncJobPatch,
    ) -> Result<LocalSyncJobUpdate> {
        crate::error::at_entry!("LocalSyncClient::update_job", async move {
            let style = self.0.folder_path_style()?;
            patch.validate_for_target(style).map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!("LocalSyncClient::update_job", Validate, Some("patch")),
                )
            })?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            let job = self.job(id).await?;
            let body = local_sync_job_patch_body(patch, job, style).map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!("LocalSyncClient::update_job", Validate),
                )
            })?;
            let operation = "update Local Sync job";
            let acknowledged: LocalSyncJob = self
                .0
                .local_sync_json(
                    operation,
                    reqwest::Method::PUT,
                    &["jobs", id.as_str()],
                    &[],
                    Some(&body),
                    true,
                )
                .await?;
            if &acknowledged.job_id != id {
                return Err(unknown(
                    operation,
                    invalid("native Local Sync update acknowledges a different job"),
                ));
            }
            let configuration = self.job(id).await.map_err(|e| unknown(operation, e))?;
            let requested_fields_match = local_sync_job_patch_matches(patch, &configuration)
                .map_err(|error| unknown(operation, error))?;
            Ok(LocalSyncJobUpdate {
                configuration,
                requested_fields_match,
            })
        })
        .await
    }

    /// Delete one native job registration, then require its actual absence.
    /// Coordinate active work separately: this is not a rollback, file deletion
    /// or proof that an already started native operation stopped.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn delete_job(self, id: &LocalSyncJobId) -> Result<LocalSyncJobRemoval> {
        crate::error::at_entry!("LocalSyncClient::delete_job", async move {
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.job(id).await?;
            let operation = "delete Local Sync job";
            let ack: serde_json::Value = self
                .0
                .local_sync_json(
                    operation,
                    reqwest::Method::DELETE,
                    &["jobs", id.as_str()],
                    &[],
                    None,
                    true,
                )
                .await?;
            if ack.as_object().is_none_or(|object| !object.is_empty()) {
                return Err(unknown(
                    operation,
                    invalid(
                        "Local Sync deletion acknowledgement differs from the known empty object",
                    ),
                ));
            }
            if self
                .jobs()
                .await
                .map_err(|e| unknown(operation, e))?
                .iter()
                .any(|j| &j.job_id == id)
            {
                return Err(unknown(
                    operation,
                    invalid("deleted Local Sync registration is still observed"),
                ));
            }
            Ok(LocalSyncJobRemoval { job_id: id.clone() })
        })
        .await
    }

    /// Probe one explicit target-side endpoint. Native capability flags are
    /// observations, not proof of all data operations or an SDK fallback.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals return directly. After dispatch, a lost or
    /// malformed reply returns `MutationOutcomeUnknown`. The probe may create a temporary object.
    /// Keep the wrapper, inspect `operation_cause()` and avoid blind retries.
    pub async fn probe_storage_endpoint(
        self,
        target: &crate::StorageTarget,
    ) -> Result<StorageProbe> {
        crate::error::at_entry!("LocalSyncClient::probe_storage_endpoint", async move {
            let endpoint = target.endpoint();
            endpoint.validate_target(self.0.folder_path_style()?)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            // A native probe may create/remove a temporary target object.
            self.0
                .local_sync_json(
                    "probe native storage endpoint",
                    reqwest::Method::POST,
                    &["probe"],
                    &[],
                    Some(&value(endpoint)?),
                    true,
                )
                .await
        })
        .await
    }

    /// List a bounded logical subpath on one explicit endpoint. The subpath is
    /// interpreted by the target backend, never by the controller filesystem.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn browse_storage_endpoint(
        self,
        endpoint: &crate::StorageTarget,
        path: &crate::FolderScope,
    ) -> Result<StorageDirectory> {
        crate::error::at_entry!("LocalSyncClient::browse_storage_endpoint", async move {
            let path = path.logical();
            let endpoint = endpoint.endpoint();
            let style = self.0.folder_path_style()?;
            endpoint.validate_target(style).map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "LocalSyncClient::browse_storage_endpoint",
                        Validate,
                        Some("endpoint")
                    ),
                )
            })?;
            endpoint.validate_directory_path(
                style,
                path,
                crate::error::context!(
                    "LocalSyncClient::browse_storage_endpoint",
                    Validate,
                    Some("path")
                ),
            )?;
            self.0
                .local_sync_json(
                    "browse native storage endpoint",
                    reqwest::Method::POST,
                    &["browse"],
                    &[],
                    Some(&serde_json::json!({"side":endpoint,"path":path})),
                    false,
                )
                .await
        })
        .await
    }

    /// Create one directory below an explicit logical parent, then independently
    /// browse the parent and require an actual matching directory. No retries,
    /// controller mkdir, rollback or backup occur.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn create_storage_directory(
        self,
        target: &crate::StorageTarget,
        parent: &crate::FolderScope,
        name: &crate::files::PathSegment,
    ) -> Result<StorageEntry> {
        crate::error::at_entry!("LocalSyncClient::create_storage_directory", async move {
            let scope = parent;
            let parent = scope.logical();
            let name = name.as_str();
            let endpoint = target.endpoint();
            let style = self.0.folder_path_style()?;
            endpoint.validate_target(style).map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "LocalSyncClient::create_storage_directory",
                        Validate,
                        Some("target")
                    ),
                )
            })?;
            endpoint.validate_directory_path(
                style,
                parent,
                crate::error::context!(
                    "LocalSyncClient::create_storage_directory",
                    Validate,
                    Some("parent")
                ),
            )?;
            endpoint.validate_directory_path(
                style,
                name,
                crate::error::context!(
                    "LocalSyncClient::create_storage_directory",
                    Validate,
                    Some("name")
                ),
            )?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            let operation = "create native storage directory";
            let entry: StorageEntry = self
                .0
                .local_sync_json(
                    operation,
                    reqwest::Method::POST,
                    &["mkdir"],
                    &[],
                    Some(&serde_json::json!({"side":endpoint,"parent":parent,"name":name})),
                    true,
                )
                .await?;
            let expected = if parent.is_empty() {
                name.to_owned()
            } else {
                format!("{parent}/{name}")
            };
            let listing = self
                .browse_storage_endpoint(target, scope)
                .await
                .map_err(|e| unknown(operation, e))?;
            if entry.path != expected
                || !entry.directory
                || !listing
                    .entries
                    .iter()
                    .any(|e| e.path == expected && e.directory)
            {
                return Err(unknown(
                    operation,
                    invalid("created storage directory was not independently observed"),
                ));
            }
            Ok(entry)
        })
        .await
    }

    /// Read a point-in-time job state and verify its exact registration identity.
    /// A state string alone does not identify a particular completed operation.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn status(self, id: &LocalSyncJobId) -> Result<LocalSyncStatus> {
        crate::error::at_entry!("LocalSyncClient::status", async move {
            let status: LocalSyncStatus = self
                .0
                .local_sync_read(
                    "read Local Sync job status",
                    &["jobs", id.as_str(), "status"],
                    &[],
                )
                .await?;
            if &status.job_id != id {
                return Err(invalid("native Local Sync status identity differs"));
            }
            Ok(status)
        })
        .await
    }

    /// Control only the currently identified operation of this job. Clone writers
    /// serialize the preflight, known empty acknowledgement and fresh readback;
    /// other management writers still require caller coordination. A receipt is
    /// not proof that in-flight I/O stopped or that prior writes were rolled back.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn control_operation(
        self,
        id: &LocalSyncJobId,
        expected: &LocalSyncOperationId,
        control: LocalSyncOperationControl,
    ) -> Result<LocalSyncControlReceipt> {
        crate::error::at_entry!("LocalSyncClient::control_operation", async move {
            let _guard = self.0.connection.mutation_lock.lock().await;
            if self.status(id).await?.operation_id.as_ref() != Some(expected) {
                return Err(invalid(
                    "Local Sync operation changed before explicit control",
                ));
            }
            let route = local_sync_control_route(control);
            let operation = "control exact native Local Sync operation";
            let ack: serde_json::Value = self
                .0
                .local_sync_json(
                    operation,
                    reqwest::Method::POST,
                    &["jobs", id.as_str(), route],
                    &[],
                    None,
                    true,
                )
                .await?;
            if ack.as_object().is_none_or(|v| !v.is_empty()) {
                return Err(unknown(
                    operation,
                    invalid("native Local Sync control acknowledgement differs"),
                ));
            }
            let observed = self.status(id).await.map_err(|e| unknown(operation, e))?;
            if observed.operation_id.as_ref() != Some(expected) {
                return Err(unknown(
                    operation,
                    invalid("Local Sync operation changed before control readback"),
                ));
            }
            Ok(LocalSyncControlReceipt {
                job_id: id.clone(),
                operation_id: expected.clone(),
                control,
                observed,
            })
        })
        .await
    }

    /// Explicitly rebuild native endpoint markers for a reviewed job snapshot.
    /// The entire fresh configuration must still match that snapshot and the
    /// native operation must be quiescent. This deliberately repairs a safety
    /// marker; verify endpoint ownership and mounts before calling. No endpoint
    /// directory creation, host filesystem fallback, retry or run is performed
    /// by the SDK. The acknowledgement/status are separate from filesystem proof.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn rebuild_markers(
        self,
        expected: &LocalSyncJob,
    ) -> Result<crate::LocalSyncMarkerRepair> {
        crate::error::at_entry!("LocalSyncClient::rebuild_markers", async move {
            let _guard = self.0.connection.mutation_lock.lock().await;
            let current = self.0.local_sync_repair_snapshot(expected).await?;
            let operation = "rebuild native Local Sync markers";
            let ack: serde_json::Value = self
                .0
                .local_sync_json(
                    operation,
                    reqwest::Method::POST,
                    &["jobs", current.job_id.as_str(), "markers", "rebuild"],
                    &[],
                    Some(&serde_json::json!({"confirmed":true,"job":current})),
                    true,
                )
                .await?;
            if ack.as_object().is_none_or(|o| !o.is_empty()) {
                return Err(unknown(
                    operation,
                    invalid(
                        "native marker rebuild acknowledgement differs from the known empty object",
                    ),
                ));
            }
            let observed = self
                .status(&expected.job_id)
                .await
                .map_err(|e| unknown(operation, e))?;
            Ok(crate::LocalSyncMarkerRepair {
                job_id: expected.job_id.clone(),
                observed,
            })
        })
        .await
    }

    /// Explicitly discard an incompatible two-way baseline and return a native
    /// recovery preview for the entire reviewed job snapshot. This can change
    /// deletion/conflict interpretation. It is not backup restoration or file
    /// execution; review the new preview and choose a separate explicit run.
    /// Current settings must still match and work must be quiescent. No retries,
    /// automatic run, controller baseline edits or filesystem fallback occur.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn recover_baseline(self, expected: &LocalSyncJob) -> Result<LocalSyncPreview> {
        crate::error::at_entry!("LocalSyncClient::recover_baseline", async move {
            if expected.mode != "bisync" {
                return Err(invalid("native baseline recovery requires a two-way job"));
            }
            let _guard = self.0.connection.mutation_lock.lock().await;
            let current = self.0.local_sync_repair_snapshot(expected).await?;
            let operation = "recover native Local Sync baseline";
            let preview: LocalSyncPreview = self
                .0
                .local_sync_json(
                    operation,
                    reqwest::Method::POST,
                    &["jobs", current.job_id.as_str(), "baseline", "recover"],
                    &[],
                    Some(&serde_json::json!({"confirmed":true,"job":current})),
                    true,
                )
                .await?;
            if preview.job_id != expected.job_id {
                return Err(unknown(
                    operation,
                    invalid("native baseline recovery selects a different job"),
                ));
            }
            let observed = self
                .preview(&expected.job_id)
                .await
                .map_err(|e| unknown(operation, e))?;
            if observed.id != preview.id || observed.operation_id != preview.operation_id {
                return Err(unknown(
                    operation,
                    invalid("native baseline recovery preview changed before readback"),
                ));
            }
            Ok(observed)
        })
        .await
    }

    /// Explicitly start analysis only. This acknowledges an operation; poll its
    /// exact identity and read the completed preview before choosing execution.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn start_preview(self, id: &LocalSyncJobId) -> Result<LocalSyncOperation> {
        crate::error::at_entry!("LocalSyncClient::start_preview", async move {
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.job(id).await?;
            let operation = "start Local Sync preview";
            let ack: LocalSyncOperation = self
                .0
                .local_sync_json(
                    operation,
                    reqwest::Method::POST,
                    &["jobs", id.as_str(), "preview"],
                    &[],
                    None,
                    true,
                )
                .await?;
            if &ack.job_id != id {
                return Err(unknown(
                    operation,
                    invalid("native preview acknowledgement selects a different job"),
                ));
            }
            Ok(ack)
        })
        .await
    }

    /// Read the current native preview. Compare its operation with the explicit
    /// start acknowledgement; another writer may have replaced the operation.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn preview(self, id: &LocalSyncJobId) -> Result<LocalSyncPreview> {
        crate::error::at_entry!("LocalSyncClient::preview", async move {
            let preview: LocalSyncPreview = self
                .0
                .local_sync_read(
                    "read Local Sync preview",
                    &["jobs", id.as_str(), "preview"],
                    &[],
                )
                .await?;
            if &preview.job_id != id {
                return Err(invalid("native Local Sync preview identity differs"));
            }
            Ok(preview)
        })
        .await
    }

    /// Read a bounded page of the exact preview's actions. An action ID of zero
    /// is valid. No filtering or automatic execution occurs.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn preview_actions(
        self,
        id: &LocalSyncJobId,
        preview: &LocalSyncPreviewId,
        page: crate::OffsetPage,
    ) -> Result<Vec<LocalSyncAction>> {
        crate::error::at_entry!("LocalSyncClient::preview_actions", async move {
            let offset = page.offset();
            let limit = page.limit().get();
            self.0
                .local_sync_read(
                    "page Local Sync preview actions",
                    &["jobs", id.as_str(), "previews", preview.as_str(), "actions"],
                    &[
                        ("offset", &offset.to_string()),
                        ("limit", &limit.to_string()),
                    ],
                )
                .await
        })
        .await
    }

    /// Read native totals for an explicit selection without running it. The body
    /// is a selection object; predicted bytes are not transferred-data evidence.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn selection_summary(
        self,
        id: &LocalSyncJobId,
        preview: &LocalSyncPreviewId,
        selection: &LocalSyncSelection,
    ) -> Result<LocalSyncSelectionSummary> {
        crate::error::at_entry!("LocalSyncClient::selection_summary", async move {
            let current = self.preview(id).await?;
            if &current.id != preview {
                return Err(invalid(
                    "Local Sync preview changed before selection summary",
                ));
            }
            selection.selected_count(current.count)?;
            self.0
                .local_sync_json(
                    "read native Local Sync selection totals",
                    reqwest::Method::POST,
                    &[
                        "jobs",
                        id.as_str(),
                        "previews",
                        preview.as_str(),
                        "selection-summary",
                    ],
                    &[],
                    Some(&value(selection)?),
                    false,
                )
                .await
        })
        .await
    }

    /// Resolve reviewed conflicts in one exact preview without executing them.
    /// The native core returns its replacement preview; the SDK independently
    /// reads that identity back. A selected missing side can plan deletions.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn resolve_conflict(
        self,
        id: &LocalSyncJobId,
        preview: &LocalSyncPreviewId,
        resolution: &LocalSyncConflictResolution,
    ) -> Result<LocalSyncPreview> {
        crate::error::at_entry!("LocalSyncClient::resolve_conflict", async move {
            let _guard = self.0.connection.mutation_lock.lock().await;
            if &self.preview(id).await?.id != preview {
                return Err(invalid(
                    "Local Sync preview changed before conflict resolution",
                ));
            }
            let operation = "resolve exact native Local Sync conflicts";
            let ack: LocalSyncPreview = self
                .0
                .local_sync_json(
                    operation,
                    reqwest::Method::POST,
                    &[
                        "jobs",
                        id.as_str(),
                        "previews",
                        preview.as_str(),
                        "resolve-conflicts",
                    ],
                    &[],
                    Some(&value(resolution)?),
                    true,
                )
                .await?;
            if &ack.job_id != id {
                return Err(unknown(
                    operation,
                    invalid("native conflict resolution selects another job"),
                ));
            }
            let observed = self.preview(id).await.map_err(|e| unknown(operation, e))?;
            if observed.id != ack.id {
                return Err(unknown(
                    operation,
                    invalid("native resolved preview changed before readback"),
                ));
            }
            Ok(observed)
        })
        .await
    }

    /// Execute only the explicit ranges in one still-current preview. The SDK
    /// rejects out-of-range/empty selections and scan issues before native POST;
    /// expiry, native dependencies and races remain authoritative on the core.
    /// No automatic action expansion, conflict resolution, retry or rollback.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn run_preview(
        self,
        id: &LocalSyncJobId,
        preview: &LocalSyncPreviewId,
        selection: &LocalSyncSelection,
    ) -> Result<LocalSyncRun> {
        crate::error::at_entry!("LocalSyncClient::run_preview", async move {
            let _guard = self.0.connection.mutation_lock.lock().await;
            let current = self.preview(id).await?;
            if &current.id != preview || current.scan_issue_count != 0 {
                return Err(invalid(
                    "Local Sync preview changed or has unresolved scan issues",
                ));
            }
            if selection.selected_count(current.count)? == 0 {
                return Err(invalid(
                    "Local Sync execution requires a nonempty exact selection",
                ));
            }
            let operation = "run exact Local Sync preview selection";
            let run: LocalSyncRun = self
                .0
                .local_sync_json(
                    operation,
                    reqwest::Method::POST,
                    &["jobs", id.as_str(), "run"],
                    &[],
                    Some(&serde_json::json!({"previewId":preview,"selection":selection})),
                    true,
                )
                .await?;
            if &run.job_id != id {
                return Err(unknown(
                    operation,
                    invalid("native run acknowledgement selects a different job"),
                ));
            }
            Ok(run)
        })
        .await
    }

    /// Read the current run snapshot; compare the exact run ID with its start
    /// receipt before interpreting its finish timestamp, summary or results.
    ///
    /// # Errors
    ///
    /// Returns request errors directly, including `Transport` and `Timeout`, or `InvalidResponse`
    /// if the reply cannot be decoded.
    pub async fn run(self, id: &LocalSyncJobId) -> Result<LocalSyncRun> {
        crate::error::at_entry!("LocalSyncClient::run", async move {
            self.0.local_sync_run_in_generation(id, None).await
        })
        .await
    }

    /// Page the exact native execution results. Failed action details remain
    /// private metadata; an HTTP success is not an all-actions-success claim.
    ///
    /// # Errors
    ///
    /// Returns request errors directly, including `Transport` and `Timeout`, or `InvalidResponse`
    /// if the reply cannot be decoded.
    pub async fn run_results(
        self,
        id: &LocalSyncJobId,
        run: &LocalSyncRunId,
        page: crate::OffsetPage,
    ) -> Result<Vec<LocalSyncActionResult>> {
        crate::error::at_entry!("LocalSyncClient::run_results", async move {
            self.0
                .local_sync_run_results_in_generation(id, run, page, None)
                .await
        })
        .await
    }

    /// Read one page of operation history. Pass `Some(id)` for one job or
    /// `None` to omit the job filter. These records cannot restore file versions.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn history(
        self,
        id: Option<&LocalSyncJobId>,
        page: crate::ListPage,
    ) -> Result<LocalSyncHistory> {
        crate::error::at_entry!("LocalSyncClient::history", async move {
            let limit = page.per_page().to_string();
            let page = page.number().to_string();
            let mut query = vec![("page", page.as_str()), ("limit", limit.as_str())];
            if let Some(id) = id {
                query.push(("jobId", id.as_str()));
            }
            self.0
                .local_sync_read("read Local Sync operation history", &["history"], &query)
                .await
        })
        .await
    }
}

pub(super) fn local_sync_control_route(control: LocalSyncOperationControl) -> &'static str {
    match control {
        LocalSyncOperationControl::Pause => "pause",
        LocalSyncOperationControl::Resume => "resume",
        LocalSyncOperationControl::Stop => "stop",
    }
}

pub(super) fn decode_local_sync_json<T: DeserializeOwned>(
    operation: &'static str,
    status: u16,
    bytes: Vec<u8>,
    mutation: bool,
    run_route: bool,
) -> Result<T> {
    let invalid_response = |bytes| {
        mutation_error(
            operation,
            mutation,
            Error::InvalidResponse {
                operation,
                response: Some(ResponseDiagnostic::new(status, bytes)),
                issue: crate::ResponseIssue::Decode,
                source: None,
                context: crate::error::context!("LocalSyncClient::history", Receive),
            },
        )
    };
    // Serde can skip invalid UTF-8 in ignored fields, including nested extensions.
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Err(invalid_response(bytes));
    };
    // Only objects with a nonempty string error are API envelopes. Arrays,
    // non-string errors and other shapes still go through the typed decoder.
    #[derive(serde::Deserialize)]
    struct Envelope<'a> {
        #[serde(default, borrow)]
        error: std::borrow::Cow<'a, str>,
    }
    let mut has_error = false;
    if text.trim_ascii_start().starts_with('{') {
        match serde_json::from_str::<Envelope<'_>>(text) {
            Ok(envelope) => has_error = !envelope.error.is_empty(),
            Err(_) => {
                // Preserve non-string error metadata, but fail closed on a
                // duplicate error key even if the target ignores unknown keys.
                #[derive(serde::Deserialize)]
                struct OtherEnvelope {
                    #[serde(rename = "error")]
                    _error: serde::de::IgnoredAny,
                }
                if serde_json::from_str::<OtherEnvelope>(text).is_err() {
                    return Err(invalid_response(bytes));
                }
            }
        }
    }
    // Both run routes decode LocalSyncRun. A complete run can report failed
    // work, whereas a bare API error must never qualify as a run.
    if !has_error || run_route {
        if let Ok(decoded) = serde_json::from_str(text) {
            return Ok(decoded);
        }
    }
    if !has_error {
        return Err(invalid_response(bytes));
    }
    Err(mutation_error(
        operation,
        mutation,
        Error::Api {
            operation,
            response: ResponseDiagnostic::new(status, bytes),
            context: crate::error::context!("LocalSyncClient::history", Receive),
        },
    ))
}

fn creation_body(
    options: &CreateLocalSyncJob,
    style: crate::PathStyle,
) -> Result<serde_json::Value> {
    let (a, b) = options.endpoints();
    crate::StorageTarget::from_snapshot(a, style)?;
    crate::StorageTarget::from_snapshot(b, style)?;
    value(options)
}

fn value(v: &impl serde::Serialize) -> Result<serde_json::Value> {
    serde_json::to_value(v).map_err(|source| crate::Error::EncodingFailed {
        source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
        context: crate::error::context!("LocalSyncClient::create_job", Persist),
    })
}
pub(super) fn local_sync_job_patch_body(
    patch: &LocalSyncJobPatch,
    mut job: LocalSyncJob,
    style: crate::PathStyle,
) -> Result<serde_json::Value> {
    if let Some(label) = &patch.label {
        job.label = label.clone();
    }
    match &patch.group {
        GroupChange::Unchanged => {}
        GroupChange::Clear => job.group = None,
        GroupChange::Set(group) => job.group = Some(group.clone()),
    }
    if patch.selects_mirror() {
        job.extra.remove("conflictPolicy");
    }
    if let Some(enabled) = patch.enabled {
        job.enabled = enabled;
    }
    if let Some(endpoint) = &patch.side_a {
        job.side_a = endpoint.clone();
    }
    if let Some(endpoint) = &patch.side_b {
        job.side_b = endpoint.clone();
    }
    let mut body = value(&job)?;
    for (key, val) in &patch.settings {
        body[key] = val.clone();
    }
    patch.validate_merged_body(&body, style)?;
    Ok(body)
}

pub(super) fn local_sync_job_patch_matches(
    patch: &LocalSyncJobPatch,
    configuration: &LocalSyncJob,
) -> Result<bool> {
    let observed_value = value(configuration)?;
    let mut endpoints_match = true;
    for (name, endpoint) in [("sideA", &patch.side_a), ("sideB", &patch.side_b)] {
        if let Some(endpoint) = endpoint {
            let expected = value(endpoint)?;
            endpoints_match &= observed_value
                .get(name)
                .is_some_and(|observed| subset_matches(&expected, observed, SubsetScope::Endpoint));
        }
    }
    let requested_fields_match = endpoints_match
        // v2.33.2 reports an unset mirror policy as an empty string after PUT.
        && (!patch.selects_mirror()
            || configuration.extra.get("conflictPolicy").is_none_or(|policy| {
                matches!(policy, serde_json::Value::String(value) if value.is_empty())
            }))
        && patch
            .label
            .as_ref()
            .is_none_or(|v| v == &configuration.label)
        && patch
            .group
            .selected()
            .is_none_or(|v| v == configuration.group.as_deref().unwrap_or_default())
        && patch.enabled.is_none_or(|v| v == configuration.enabled)
        && patch
            .settings
            .iter()
            .all(|(k, v)| selected_job_setting_matches(k, v, observed_value.get(k)));
    Ok(requested_fields_match)
}

fn selected_job_setting_matches(
    key: &str,
    expected: &serde_json::Value,
    actual: Option<&serde_json::Value>,
) -> bool {
    actual.is_some_and(|actual| {
        expected == actual
            || (key == "ignoreLines"
                && expected.as_array().is_some_and(Vec::is_empty)
                && actual.is_null())
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubsetScope {
    Job,
    Endpoint,
    Other,
}

pub(super) fn requested_subset(expected: &serde_json::Value, actual: &serde_json::Value) -> bool {
    subset_matches(expected, actual, SubsetScope::Job)
}

fn subset_matches(
    expected: &serde_json::Value,
    actual: &serde_json::Value,
    scope: SubsetScope,
) -> bool {
    match (expected, actual) {
        (serde_json::Value::Object(a), serde_json::Value::Object(b)) => a.iter().all(|(key, v)| {
            match b.get(key) {
                Some(actual)
                    if key == "ignoreLines"
                        && a.contains_key("sideA")
                        && a.contains_key("sideB") =>
                {
                    selected_job_setting_matches(key, v, Some(actual))
                }
                Some(actual) => {
                    let child =
                        if scope == SubsetScope::Job && matches!(key.as_str(), "sideA" | "sideB") {
                            SubsetScope::Endpoint
                        } else {
                            SubsetScope::Other
                        };
                    subset_matches(v, actual, child)
                }
                // v2.33.2 omits the native default timeout only on storage endpoints.
                None if scope == SubsetScope::Endpoint && key == "connectTimeoutSec" => {
                    v.as_u64() == Some(0)
                        && matches!(
                            a.get("fsType").and_then(serde_json::Value::as_str),
                            Some("basic" | "ftp" | "smb" | "sftp" | "webdav")
                        )
                        && a.get("fsType") == b.get("fsType")
                }
                // Verified v2.33.2 endpoint serialization omits false TLS
                // bypass flags. SFTP also omits disabled compression and an
                // empty password for explicit private-key authentication.
                // Explicit null, enabled bypass and unknown options still fail.
                None => {
                    let protocol = a.get("fsType").and_then(serde_json::Value::as_str);
                    (key == "insecureTls"
                        && v == &serde_json::Value::Bool(false)
                        && matches!(protocol, Some("sftp" | "webdav")))
                        || (protocol == Some("sftp")
                            && ((key == "enableCompression"
                                && v == &serde_json::Value::Bool(false))
                                || (key == "password"
                                    && v.as_str() == Some("")
                                    && a.get("privateKey")
                                        .and_then(serde_json::Value::as_str)
                                        .is_some_and(|key| !key.is_empty()))))
                }
            }
        }),
        _ => expected == actual,
    }
}
fn unknown(operation: &'static str, source: Error) -> Error {
    mutation_error(operation, true, source)
}

#[cfg(test)]
mod subset_contracts {
    use super::{requested_subset, selected_job_setting_matches};
    use serde_json::json;

    #[test]
    fn mirror_policy_readback_does_not_relax_two_way_policy_matching() -> crate::Result<()> {
        use crate::sync::{
            LocalSyncConflictPolicy, LocalSyncJob, LocalSyncJobPatch, LocalSyncMode,
        };

        let mut job: LocalSyncJob = serde_json::from_value(json!({
            "jobId":"synthetic", "label":"reviewed", "mode":"mirror_a_to_b",
            "sideA":{"fsType":"basic","uri":"/source","transfers":1},
            "sideB":{"fsType":"basic","uri":"/target","transfers":1},
            "enabled":true, "syncOnStartup":false, "deleteExtraneous":false
        }))
        .expect("valid synthetic job");
        let mirror = LocalSyncJobPatch::default().mode(LocalSyncMode::MirrorAToB {
            delete_extraneous: false,
        });
        assert!(super::local_sync_job_patch_matches(&mirror, &job)?);
        for policy in [
            json!(""),
            json!(null),
            json!(false),
            json!(0),
            json!([]),
            json!({}),
            json!(" "),
            json!("manual"),
            json!("future"),
        ] {
            job.extra.insert("conflictPolicy".into(), policy.clone());
            assert_eq!(
                super::local_sync_job_patch_matches(&mirror, &job)?,
                policy == json!("")
            );
        }
        job.mode = "bisync".into();
        let two_way = LocalSyncJobPatch::default().mode(LocalSyncMode::Bidirectional {
            conflict_policy: LocalSyncConflictPolicy::Manual,
        });
        for policy in ["", "newer", "manual"] {
            job.extra.insert("conflictPolicy".into(), json!(policy));
            assert_eq!(
                super::local_sync_job_patch_matches(&two_way, &job)?,
                policy == "manual"
            );
        }
        Ok(())
    }

    #[test]
    fn only_known_job_endpoints_can_omit_integer_zero_timeout() {
        for protocol in ["basic", "ftp", "smb", "sftp", "webdav"] {
            let expected = json!({"sideA":{"fsType":protocol,"connectTimeoutSec":0}});
            let omitted = json!({"sideA":{"fsType":protocol}});
            assert!(requested_subset(&expected, &omitted));
            assert!(requested_subset(&expected, &expected));
            for invalid in [json!(null), json!(false), json!("0"), json!(0.0), json!(7)] {
                let mut changed = expected.clone();
                changed["sideA"]["connectTimeoutSec"] = invalid;
                assert!(!requested_subset(&changed, &omitted));
                assert!(!requested_subset(&expected, &changed));
            }
        }
        assert!(!requested_subset(
            &json!({"sideB":{"fsType":"future","connectTimeoutSec":0}}),
            &json!({"sideB":{"fsType":"future"}}),
        ));
        assert!(!requested_subset(
            &json!({"sideB":{"connectTimeoutSec":0}}),
            &json!({"sideB":{}}),
        ));
        let endpoint = json!({"fsType":"basic","connectTimeoutSec":0});
        let omitted = json!({"fsType":"basic"});
        assert!(!requested_subset(
            &json!({"other":endpoint}),
            &json!({"other":omitted})
        ));
        assert!(!requested_subset(
            &json!({"nested":{"sideA":endpoint}}),
            &json!({"nested":{"sideA":omitted}})
        ));
        assert!(!requested_subset(
            &json!({"sideA":endpoint}),
            &json!({"sideA":{"fsType":"ftp"}})
        ));
        assert!(!requested_subset(
            &json!({"sideA":{"fsType":"basic","future":0}}),
            &json!({"sideA":omitted})
        ));
    }

    #[test]
    fn only_known_storage_tls_false_defaults_can_be_omitted() {
        for protocol in ["webdav", "sftp"] {
            let expected = json!({"fsType": protocol, "insecureTls": false});
            assert!(requested_subset(&expected, &json!({"fsType": protocol})));
            assert!(requested_subset(&expected, &expected));
            for actual in [
                json!({"fsType": protocol, "insecureTls": true}),
                json!({"fsType": protocol, "insecureTls": null}),
                json!({"fsType": protocol, "insecureTls": "false"}),
                json!({"fsType": "unknown"}),
            ] {
                assert!(!requested_subset(&expected, &actual));
            }
            assert!(!requested_subset(
                &json!({"fsType": protocol, "insecureTls": true}),
                &json!({"fsType": protocol})
            ));
            assert!(!requested_subset(
                &json!({"fsType": protocol, "unverifiedFlag": false}),
                &json!({"fsType": protocol})
            ));
        }
        for protocol in ["basic", "ftp", "smb", "unknown"] {
            assert!(!requested_subset(
                &json!({"fsType": protocol, "insecureTls": false}),
                &json!({"fsType": protocol})
            ));
        }
        assert!(!requested_subset(
            &json!({"insecureTls": false}),
            &json!({})
        ));
    }
    #[test]
    fn sftp_key_readback_only_equates_missing_empty_password_with_explicit_key() {
        let expected = json!({"fsType":"sftp","privateKey":"private-pem","password":""});
        assert!(requested_subset(
            &expected,
            &json!({"fsType":"sftp","privateKey":"private-pem"})
        ));
        for actual in [
            json!({"fsType":"sftp"}),
            json!({"fsType":"sftp","privateKey":"different"}),
            json!({"fsType":"sftp","privateKey":"private-pem","password":null}),
        ] {
            assert!(!requested_subset(&expected, &actual));
        }
        for expected in [
            json!({"fsType":"ftp","privateKey":"private-pem","password":""}),
            json!({"fsType":"sftp","privateKey":"","password":""}),
            json!({"fsType":"sftp","password":""}),
            json!({"fsType":"sftp","privateKey":"private-pem","password":"required"}),
        ] {
            assert!(!requested_subset(
                &expected,
                &json!({"fsType":"sftp","privateKey":"private-pem"})
            ));
        }
    }
    #[test]
    fn only_the_observed_sftp_compression_false_default_can_be_omitted() {
        assert!(selected_job_setting_matches(
            "ignoreLines",
            &json!([]),
            Some(&json!(null))
        ));
        assert!(!selected_job_setting_matches(
            "ignoreLines",
            &json!([]),
            None
        ));
        assert!(!selected_job_setting_matches(
            "ignoreLines",
            &json!(["*.tmp"]),
            Some(&json!(null))
        ));
        assert!(!selected_job_setting_matches(
            "password",
            &json!([]),
            Some(&json!(null))
        ));
        let expected = json!({"fsType":"sftp","enableCompression":false});
        assert!(requested_subset(&expected, &json!({"fsType":"sftp"})));
        assert!(!requested_subset(
            &expected,
            &json!({"fsType":"sftp","enableCompression":true})
        ));
        assert!(!requested_subset(
            &expected,
            &json!({"fsType":"sftp","enableCompression":null})
        ));
        assert!(!requested_subset(
            &json!({"fsType":"sftp","enableCompression":true}),
            &json!({"fsType":"sftp"})
        ));
        assert!(!requested_subset(
            &json!({"fsType":"ftp","enableCompression":false}),
            &json!({"fsType":"ftp"})
        ));
        assert!(!requested_subset(
            &json!({"fsType":"sftp","password":"required"}),
            &json!({"fsType":"sftp"})
        ));
    }
}

#[test]
fn borrowed_preflight_distinguishes_runs_envelopes_and_invalid_json() -> Result<()> {
    let decode = |body: &[u8]| {
        decode_local_sync_json::<LocalSyncRun>("read run", 200, body.to_vec(), false, true)
    };
    let run = decode(br#"{"id":"run","jobId":"job","started":"a","finished":"b","count":1,"summary":{"completed":0,"failed":1,"skipped":0},"error":"failed"}"#)?;
    assert_eq!(run.error.as_deref(), Some("failed"));
    assert!(matches!(
        decode(br#"{"error":"failed"}"#),
        Err(Error::Api { .. })
    ));
    assert!(matches!(
        decode(br#"{"error":"failed"} trailing"#),
        Err(Error::InvalidResponse { .. })
    ));
    let body = br#" {"error":"bad\nmessage","data":[1,2]}"#;
    assert!(
        matches!(decode_local_sync_json::<serde::de::IgnoredAny>("write", 200, body.to_vec(), true, false),
        Err(Error::MutationOutcomeUnknown { source, .. }) if matches!(&*source, Error::Api { response, .. } if response.body_bytes() == body))
    );
    assert!(matches!(
        decode_local_sync_json::<serde::de::IgnoredAny>(
            "list",
            200,
            br#"{"error":"","error":"bad"}"#.to_vec(),
            false,
            false
        ),
        Err(Error::InvalidResponse { .. })
    ));
    decode_local_sync_json::<serde::de::IgnoredAny>(
        "list",
        200,
        br#"{"error":null}"#.to_vec(),
        false,
        false,
    )?;
    let values: Vec<u32> = decode_local_sync_json("list", 200, b"[1,2]".to_vec(), false, false)?;
    assert_eq!(values, [1, 2]);
    Ok(())
}

#[cfg(test)]
mod utf8_tests {
    use super::*;
    use crate::sync::{EventGapReason, LocalSyncEventOptions, LocalSyncEventStreamItem};
    use crate::{ApiKey, ConnectOptions, ManagementEndpoint};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const VERSION: &[u8] = br#"{"version":"v2.33.2","os":"linux","arch":"amd64"}"#;
    const STATUS: &[u8] =
        br#"{"myID":"AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA"}"#;

    async fn connect(replies: Vec<Vec<u8>>) -> (Client, tokio::task::JoinHandle<usize>) {
        let listener = crate::internal::test_net::bind_loopback_excluding_default_async()
            .await
            .unwrap();
        let endpoint =
            ManagementEndpoint::http(&format!("http://{}/", listener.local_addr().unwrap()))
                .unwrap();
        let server = tokio::spawn(async move {
            let mut posts = 0;
            for body in [VERSION.to_vec(), STATUS.to_vec()]
                .into_iter()
                .chain(replies)
            {
                let (mut socket, _) =
                    tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    assert!(head.len() < 8192);
                    head.push(socket.read_u8().await.unwrap());
                }
                if head.starts_with(b"POST ") {
                    assert!(head.starts_with(b"POST /rest/localsync/jobs/job/run "));
                    posts += 1;
                    let length = std::str::from_utf8(&head)
                        .unwrap()
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                        .unwrap()
                        .1
                        .trim()
                        .parse::<usize>()
                        .unwrap();
                    assert!(length <= 8192);
                    socket.read_exact(&mut vec![0; length]).await.unwrap();
                }
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                socket.write_all(header.as_bytes()).await.unwrap();
                socket.write_all(&body).await.unwrap();
            }
            posts
        });
        let options = ConnectOptions::new(endpoint, ApiKey::new("synthetic").unwrap());
        (Client::connect(options).await.unwrap(), server)
    }

    #[tokio::test]
    async fn locked_update_rejects_either_invalid_side_and_unsafe_deletion() -> Result<()> {
        for field in ["sideA", "sideB", "mode"] {
            let mut job = serde_json::json!({"jobId":"job","label":"test","sideA":{"fsType":"basic","uri":"/a","transfers":2},"sideB":{"fsType":"basic","uri":"/b","transfers":2},"mode":"mirror_a_to_b","enabled":false,"syncOnStartup":false,"deleteExtraneous":true});
            if field == "mode" {
                job["mode"] = "bisync".into();
            } else {
                job[field]["transfers"] = 0.into();
            }
            let (client, server) =
                connect(vec![STATUS.to_vec(), job.to_string().into_bytes()]).await;
            let id = LocalSyncJobId::parse("job")?;
            let patch = LocalSyncJobPatch::default().label("new");
            let guard = client.connection.mutation_lock.lock().await;
            let update = client.local_sync().update_job(&id, &patch);
            tokio::pin!(update);
            assert!(tokio::time::timeout(std::time::Duration::ZERO, &mut update)
                .await
                .is_err());
            drop(guard);
            assert!(matches!(update.await, Err(Error::InvalidInput { .. })));
            assert_eq!(server.await.unwrap(), 0);
        }
        Ok(())
    }

    fn extension(mut body: Vec<u8>, byte: u8) -> Vec<u8> {
        *body.iter_mut().find(|value| **value == b'X').unwrap() = byte;
        body
    }

    fn assert_invalid(error: &Error, body: &[u8]) {
        let Error::InvalidResponse {
            response: Some(response),
            ..
        } = error
        else {
            panic!("expected InvalidResponse, got {error:?}");
        };
        assert_eq!(response.status(), 200);
        assert_eq!(response.body_bytes(), body);
    }

    #[tokio::test]
    async fn events_and_subscription_validate_ignored_extensions() -> Result<()> {
        for byte in [b'X', 0xff] {
            let body = extension(br#"{"events":[{"sequence":1,"type":"start","time":"now"}],"cursor":1,"reset":false,"missed":false,"ext":"X"}"#.to_vec(), byte);
            let mut replies = vec![
                STATUS.into(),
                body.clone(),
                STATUS.into(),
                STATUS.into(),
                body.clone(),
            ];
            if byte == b'X' {
                replies.push(STATUS.into());
            }
            let (client, server) = connect(replies).await;
            let single = client
                .local_sync()
                .events(0, crate::LocalSyncEventWait::ImmediateZero)
                .await;
            let mut stream = client.local_sync().subscribe_events(
                LocalSyncEventOptions::default().wait(crate::LocalSyncEventWait::ImmediateZero)?,
            )?;
            let first = stream.next().await.unwrap()?;
            if byte == b'X' {
                let batch = single?;
                assert_eq!(batch.cursor, 1);
                assert_eq!(batch.events[0].sequence, 1);
                assert!(
                    matches!(first, LocalSyncEventStreamItem::Event { event, .. } if event.sequence == 1)
                );
                assert_eq!(stream.cursor().last_sequence(), 1);
            } else {
                assert_invalid(&single.unwrap_err(), &body);
                assert!(
                    matches!(first, LocalSyncEventStreamItem::Gap(gap) if gap.reason == EventGapReason::BatchUnavailable)
                );
                assert_invalid(&stream.next().await.unwrap().unwrap_err(), &body);
                assert_eq!(stream.cursor().last_sequence(), 0);
            }
            assert_eq!(server.await.unwrap(), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn run_preview_validates_summary_extensions_without_retrying() -> Result<()> {
        let preview = br#"{"id":"preview","jobId":"job","operationId":"operation","count":1,"expiresAt":"native-time","scanIssueCount":0}"#;
        for (byte, error) in [(b'X', None), (b'X', Some("native failure")), (0xff, None)] {
            let mut run = serde_json::json!({
                "id":"run", "jobId":"job", "started":"native-time", "finished":"0001-01-01T00:00:00Z", "count":1,
                "summary":{"completed":0,"failed":0,"skipped":0,"ext":"X"}
            });
            if let Some(message) = error {
                run["error"] = message.into();
            }
            let body = extension(serde_json::to_vec(&run).unwrap(), byte);
            let (client, server) = connect(vec![
                STATUS.into(),
                preview.to_vec(),
                STATUS.into(),
                body.clone(),
            ])
            .await;
            let result = client
                .local_sync()
                .run_preview(
                    &LocalSyncJobId::parse("job")?,
                    &LocalSyncPreviewId::parse("preview")?,
                    &LocalSyncSelection::all(),
                )
                .await;
            assert_eq!(server.await.unwrap(), 1);
            if byte == b'X' {
                let receipt = result?;
                assert_eq!(receipt.id.as_str(), "run");
                assert_eq!(receipt.error.as_deref(), error);
            } else {
                let Error::MutationOutcomeUnknown { source, .. } = result.unwrap_err() else {
                    panic!("expected an unknown mutation outcome");
                };
                assert_invalid(&source, &body);
            }
        }
        Ok(())
    }
}
