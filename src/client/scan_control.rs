//! Explicit scan scopes and partial per-folder scheduling settings.
use std::collections::BTreeMap;

use super::{workflow_write_result, Client};
use crate::operations::ScanCycle;
use crate::{
    Error, EventStreamItem, EventStreamPolicy, FolderConfig, FolderId, FolderScanConfig,
    FolderScanPatch, FolderScanUpdate, FolderState, OperationOptions, OperationPhase, Result,
    ScanFolderObservation, ScanPhase, ScanScope, ScanWorkflowReport, TargetPath,
};
use reqwest::Method;
use serde::Deserialize;

const SCAN: &str = "request the specified scan";
const WATCH: &str = "observe the specified scan";

impl Client {
    pub(super) fn scan_subpath_query<'a>(
        &self,
        folder: &'a FolderId,
        paths: &'a [TargetPath],
    ) -> Result<Vec<(&'static str, &'a str)>> {
        self.scan_subpath_query_at(folder, paths, || {
            crate::error::context!(
                "SyncClient::scan_delivery_batch_and_verify",
                Validate,
                Some("batch")
            )
        })
    }

    fn scan_subpath_query_at<'a>(
        &self,
        folder: &'a FolderId,
        paths: &'a [TargetPath],
        context: impl Fn() -> crate::ErrorContext,
    ) -> Result<Vec<(&'static str, &'a str)>> {
        if paths.is_empty() {
            return Err(Error::InvalidInput {
                reason: "subpath scan requires at least one explicit subpath",
                issue: crate::InputIssue::Missing,
                context: context(),
            });
        }
        if paths.len() > 256 {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::InputItems,
                limit: 256,
                context: context(),
            });
        }
        let style = self.folder_path_style()?;
        let mut query = vec![("folder", folder.as_str())];
        for path in paths {
            query.push((
                "sub",
                crate::scans::validate_subpath(path, style)
                    .map_err(|error| crate::core::validation_at(error, context()))?,
            ));
        }
        Ok(query)
    }

    async fn scan_configurations(
        &self,
        scope: &ScanScope,
    ) -> Result<BTreeMap<FolderId, FolderConfig>> {
        if let ScanScope::Folder(id) | ScanScope::Subpaths { folder: id, .. } = scope {
            return Ok(BTreeMap::from([(
                id.clone(),
                self.folders().get(id).await?,
            )]));
        }
        let mut folders = BTreeMap::new();
        for folder in self.folders().list().await? {
            if folders.insert(folder.id.clone(), folder).is_some() {
                return Err(Error::ObservationLost {
                    issue: crate::ObservationIssue::ScanContinuity,
                    context: crate::error::context!(
                        "SyncClient::folder_scan_configuration",
                        Observe
                    ),
                });
            }
        }
        Ok(folders)
    }

    async fn check_scan_generation(&self, expected: &str) -> Result<()> {
        self.observe_control_identity().await?;
        if self.system_status().await?.start_time.as_deref() != Some(expected) {
            return Err(Error::StateChanged {
                kind: crate::ChangeKind::Generation,
                context: crate::error::context!("SyncClient::folder_scan_configuration", Observe),
            });
        }
        Ok(())
    }
}
impl crate::sync::SyncClient<'_> {
    /// Read actual scan scheduling settings for an existing folder.
    ///
    /// # Errors
    ///
    /// Returns `FolderNotFound` if the selected folder is absent or propagates the configuration
    /// read failure.
    pub async fn folder_scan_configuration(self, folder: &FolderId) -> Result<FolderScanConfig> {
        crate::error::at_entry!("SyncClient::folder_scan_configuration", async move {
            #[derive(Deserialize)]
            struct Entry {
                id: FolderId,
                #[serde(flatten)]
                scan: FolderScanConfig,
            }
            #[derive(Deserialize)]
            struct Config {
                folders: Vec<Entry>,
            }
            self.0.system_status().await?;
            let config: Config = self
                .0
                .connection
                .get_json("read folder scan configuration", "rest/config")
                .await?;
            config
                .folders
                .into_iter()
                .find(|x| x.id == *folder)
                .map(|x| x.scan)
                .ok_or_else(|| Error::FolderNotFound {
                    id: folder.clone(),
                    context: crate::error::context!(
                        "SyncClient::folder_scan_configuration",
                        Preflight
                    ),
                })
        })
        .await
    }

    /// Patch selected scan settings once, without retry or automatic restart.
    /// Readback is distinct from a watcher readiness or scan completion receipt.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn update_scan_configuration(
        self,
        folder: &FolderId,
        patch: &FolderScanPatch,
    ) -> Result<FolderScanUpdate> {
        crate::error::at_entry!("SyncClient::update_scan_configuration", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!(
                    "SyncClient::update_scan_configuration",
                    Validate,
                    Some("folder")
                ),
            )?;
            patch.validate_for_write().map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "SyncClient::update_scan_configuration",
                        Validate,
                        Some("patch")
                    ),
                )
            })?;
            let url = self.0.connection.folder_url(folder)?;
            let body =
                serde_json::to_value(patch).map_err(|source| crate::Error::EncodingFailed {
                    source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
                    context: crate::error::context!(
                        "SyncClient::update_scan_configuration",
                        Validate,
                        Some("patch")
                    ),
                })?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            self.0.folders().get(folder).await?;
            self.0
                .connection
                .request_bytes(
                    "update folder scan configuration",
                    reqwest::Method::PATCH,
                    url,
                    Some(&body),
                    true,
                )
                .await?;
            let configuration = self
                .folder_scan_configuration(folder)
                .await
                .map_err(|source| Error::MutationOutcomeUnknown {
                    operation: "read back changed folder scan configuration",
                    source: Box::new(source),
                    context: crate::error::context!(
                        "SyncClient::update_scan_configuration",
                        Dispatch
                    ),
                })?;
            Ok(FolderScanUpdate {
                requested_fields_match: patch.matches(&configuration),
                configuration,
            })
        })
        .await
    }

    /// Request a scan of 1..=256 relative target subpaths. This acknowledgement
    /// does not correlate an observed cycle with this particular request.
    ///
    /// # Errors
    ///
    /// Returns `ScanNotIdle` if the folder is not ready.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn request_scan_subpaths(
        self,
        folder: &FolderId,
        subpaths: &[TargetPath],
    ) -> Result<()> {
        crate::error::at_entry!("SyncClient::request_scan_subpaths", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!(
                    "SyncClient::request_scan_subpaths",
                    Validate,
                    Some("folder")
                ),
            )?;
            let query = self.0.scan_subpath_query_at(folder, subpaths, || {
                crate::error::context!(
                    "SyncClient::request_scan_subpaths",
                    Validate,
                    Some("subpaths")
                )
            })?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            if self.0.folders().get(folder).await?.paused {
                return Err(Error::ScanNotIdle {
                    context: crate::error::context!("SyncClient::request_scan_subpaths", Observe),
                });
            }
            let url = self.0.connection.management_url("rest/db/scan", &query)?;
            self.0
                .connection
                .request_bytes(
                    "request subpath scan",
                    reqwest::Method::POST,
                    url,
                    None,
                    true,
                )
                .await
                .map(|_| ())
        })
        .await
    }

    /// Request scans for all folders handled by the engine. Paused folders are
    /// governed by the engine. This does not resume folders or await completion.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn request_all_scans(self) -> Result<()> {
        crate::error::at_entry!("SyncClient::request_all_scans", async move {
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let url = self.0.connection.management_url("rest/db/scan", &[])?;
            self.0
                .connection
                .request_bytes(
                    "request all folder scans",
                    reqwest::Method::POST,
                    url,
                    None,
                    true,
                )
                .await
                .map(|_| ())
        })
        .await
    }

    /// Submit one scan while observing the selected, initially idle folders.
    /// An all-folders request includes each unpaused folder in one native
    /// request. If an unpaused folder is busy, the report refuses dispatch.
    /// Cancel and timeout end SDK waiting without stopping or resubmitting scans.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if operation setup fails validation. Inspect `Ok(report)` for the
    /// original result and subsequent evidence.
    /// Distinguish preflight failures and explicit refusals from a reported
    /// [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown) after dispatch.
    pub async fn scan_and_observe(
        self,
        scope: ScanScope,
        options: OperationOptions,
    ) -> Result<ScanWorkflowReport> {
        crate::error::at_entry!("SyncClient::scan_and_observe", async move {
            let location =
                || crate::error::context!("SyncClient::scan_and_observe", Validate, Some("scope"));
            if let ScanScope::Folder(folder) | ScanScope::Subpaths { folder, .. } = &scope {
                crate::folders::validate_write_id(folder, location())?;
            }
            let query = match &scope {
                ScanScope::Folder(folder) => vec![("folder", folder.as_str())],
                ScanScope::Subpaths { folder, paths } => {
                    self.0.scan_subpath_query_at(folder, paths, location)?
                }
                ScanScope::All => Vec::new(),
            };
            let url = self.0.connection.management_url("rest/db/scan", &query)?;
            let context = options.start()?;
            let mut stream = None;
            let mut event_start = None;
            let mut write = Default::default();
            let mut pending = BTreeMap::new();
            let mut folders = BTreeMap::new();
            let submission = context
                .wait(context.dispatch_deadline(), SCAN, async {
                    context.phase(OperationPhase::Checking);
                    let _guard = self.0.connection.mutation_lock.lock().await;
                    self.0.observe_control_identity().await?;
                    let generation = self.0.system_status().await?.into_generation().ok_or(
                        Error::ObservationLost {
                            issue: crate::ObservationIssue::ScanContinuity,
                            context: crate::error::context!(
                                "SyncClient::scan_and_observe",
                                Observe
                            ),
                        },
                    )?;
                    let initial = self.0.scan_configurations(&scope).await?;
                    for (id, entry) in &initial {
                        if entry.paused {
                            folders.insert(id.clone(), ScanFolderObservation::Paused);
                        }
                    }
                    if (initial.len() == folders.len())
                        || (matches!(scope, ScanScope::Folder(_) | ScanScope::Subpaths { .. })
                            && !folders.is_empty())
                    {
                        return Err(Error::ScanNotIdle {
                            context: crate::error::context!(
                                "SyncClient::scan_and_observe",
                                Observe
                            ),
                        });
                    }
                    let events = self
                        .subscribe_events(
                            crate::ManagementEventSource::default(),
                            EventStreamPolicy::default().reconnect_attempts(0)?,
                        )
                        .await?;
                    let start = events.cursor().clone();
                    stream = Some(events);
                    if start.engine_started_at() != Some(generation.as_str()) {
                        return Err(Error::StateChanged {
                            kind: crate::ChangeKind::Generation,
                            context: crate::error::context!(
                                "SyncClient::scan_and_observe",
                                Observe
                            ),
                        });
                    }
                    event_start = Some(start);
                    for (id, entry) in &initial {
                        if entry.paused {
                            continue;
                        }
                        let state = self.0.folders().status(id).await?.state;
                        if state != Some(FolderState::Idle) {
                            folders.insert(
                                id.clone(),
                                ScanFolderObservation::Unavailable {
                                    source: Error::ScanNotIdle {
                                        context: crate::error::context!(
                                            "SyncClient::scan_and_observe",
                                            Observe
                                        ),
                                    },
                                },
                            );
                            return Err(Error::ScanNotIdle {
                                context: crate::error::context!(
                                    "SyncClient::scan_and_observe",
                                    Observe
                                ),
                            });
                        }
                        folders.insert(
                            id.clone(),
                            ScanFolderObservation::Pending {
                                last_phase: ScanPhase::AwaitingStart,
                            },
                        );
                        pending.insert(id.clone(), (entry.path.clone(), ScanCycle::new()));
                    }
                    let current = self.0.scan_configurations(&scope).await?;
                    if initial.len() != current.len()
                        || initial.iter().any(|(id, entry)| {
                            current.get(id).is_none_or(|now| {
                                now.path != entry.path || now.paused != entry.paused
                            })
                        })
                    {
                        return Err(Error::StateChanged {
                            kind: crate::ChangeKind::Configuration,
                            context: crate::error::context!(
                                "SyncClient::scan_and_observe",
                                Observe
                            ),
                        });
                    }
                    self.0.check_scan_generation(&generation).await?;
                    let request = self
                        .0
                        .connection
                        .authorized_request(Method::POST, url, None);
                    self.0
                        .connection
                        .send_workflow_write(SCAN, request, &context, &mut write, None)
                        .await
                        .map(|_| ())
                })
                .await;
            let original = workflow_write_result(SCAN, write, submission);
            let mut report = ScanWorkflowReport {
                scope,
                write,
                original,
                event_start,
                event_gap: None,
                folders,
                observation_error: None,
            };
            if let Some(mut stream) = stream {
                let refused = write.response_complete
                    && matches!(
                        &report.original,
                        Err(Error::Authentication { .. } | Error::AccessDenied { .. })
                    );
                if let Some(generation) = report
                    .event_start
                    .as_ref()
                    .and_then(crate::EventCursor::engine_started_at)
                    .filter(|_| write.dispatched && !refused)
                {
                    context.phase(OperationPhase::Verifying);
                    report.observation_error = context
                        .wait(context.deadline, WATCH, async {
                            while !pending.is_empty() {
                                let event = match stream.next().await {
                                    Some(Ok(EventStreamItem::Event(event))) => event,
                                    Some(Ok(EventStreamItem::Gap(gap))) => {
                                        report.event_gap = Some(gap);
                                        return Err(Error::ObservationLost {
                                            issue: crate::ObservationIssue::ScanContinuity,
                                            context: crate::error::context!(
                                                "SyncClient::scan_and_observe",
                                                Observe
                                            ),
                                        });
                                    }
                                    Some(Ok(_)) => continue,
                                    Some(Err(error)) => return Err(error),
                                    None => {
                                        return Err(Error::ObservationLost {
                                            issue: crate::ObservationIssue::ScanContinuity,
                                            context: crate::error::context!(
                                                "SyncClient::scan_and_observe",
                                                Observe
                                            ),
                                        })
                                    }
                                };
                                let Some(id) = event.data()["folder"]
                                    .as_str()
                                    .and_then(|raw| FolderId::parse(raw).ok())
                                else {
                                    continue;
                                };
                                let Some((path, cycle)) = pending.get_mut(&id) else {
                                    continue;
                                };
                                let observed = match cycle.accept(event) {
                                    Err(source) => ScanFolderObservation::Unavailable { source },
                                    Ok(_) if cycle.has_ended() => {
                                        self.0.check_scan_generation(generation).await?;
                                        let snapshot = async {
                                            if self.0.folders().get(&id).await?.path != *path {
                                                return Err(Error::StateChanged {
                                                    kind: crate::ChangeKind::Configuration,
                                                    context: crate::error::context!(
                                                        "SyncClient::scan_and_observe",
                                                        Observe
                                                    ),
                                                });
                                            }
                                            self.0.folders().status(&id).await
                                        }
                                        .await;
                                        self.0.check_scan_generation(generation).await?;
                                        match snapshot
                                            .and_then(|value| cycle.finish(id.clone(), value))
                                        {
                                            Ok(value) => ScanFolderObservation::CycleObserved(
                                                Box::new(value),
                                            ),
                                            Err(source) => {
                                                ScanFolderObservation::Unavailable { source }
                                            }
                                        }
                                    }
                                    Ok(_) => {
                                        report.folders.insert(
                                            id,
                                            ScanFolderObservation::Pending {
                                                last_phase: cycle.phase(),
                                            },
                                        );
                                        continue;
                                    }
                                };
                                pending.remove(&id);
                                report.folders.insert(id, observed);
                            }
                            Ok(())
                        })
                        .await
                        .err();
                }
                if let Err(source) = stream.close().await {
                    report.observation_error.get_or_insert(source);
                }
            }
            context.phase(OperationPhase::Finished);
            Ok(report)
        })
        .await
    }
}
