//! Explicit selective browse/search and conditional feature requests.
use super::{workflow_write_result, Client};
use crate::{
    Error, FolderId, FolderScope, FolderSelectiveConfig, FolderSelectiveUpdate, OperationOptions,
    OperationPhase, RelativeSubpath, ResponseDiagnostic, Result, SelectiveAcknowledgement,
    SelectiveAction, SelectiveBrowseOptions, SelectiveEntry, SelectivePathOutcome,
    SelectivePathReport, SelectiveSearchOptions, SelectiveSearchPage, SelectiveTree,
};
use serde::Deserialize;
impl Client {
    async fn observe_selective_child(
        &self,
        folder: &FolderId,
        parent: &SelectiveBrowseOptions,
        name: &str,
    ) -> Result<SelectiveEntry> {
        let mut tree = self.folders().browse_selective(folder, parent).await?;
        self.system_status().await?;
        tree.entries
            .remove(name)
            .filter(|entry| entry.name == name)
            .ok_or(Error::PreconditionFailed {
                reason: "the engine index did not return the exact selected path",
                condition: crate::Precondition::ObservationState,
                context: crate::error::context!(
                    "FoldersClient::set_selective_path_and_verify",
                    Observe
                ),
            })
    }

    fn selection_url(
        &self,
        folder: &FolderId,
        path: &str,
        action: SelectiveAction,
    ) -> Result<url::Url> {
        let selected = if action == SelectiveAction::Select {
            "true"
        } else {
            "false"
        };
        let remove = if action == SelectiveAction::RemoveFromAll {
            "true"
        } else {
            "false"
        };
        self.connection.management_url(
            "rest/folder/selector",
            &[
                ("folder", folder.as_str()),
                ("path", path),
                ("selected", selected),
                ("removefromall", remove),
            ],
        )
    }
}
impl crate::folders::FoldersClient<'_> {
    /// Read an actual index tree with bounded explicit depth.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn browse_selective(
        self,
        folder: &FolderId,
        options: &SelectiveBrowseOptions,
    ) -> Result<SelectiveTree> {
        crate::error::at_entry!("FoldersClient::browse_selective", async move {
            let at_options = |error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "FoldersClient::browse_selective",
                        Validate,
                        Some("options")
                    ),
                )
            };
            options.validate().map_err(at_options)?;
            let prefix = options
                .scope
                .protocol(self.0.folder_path_style()?)
                .map_err(at_options)?;
            self.0.system_status().await?;
            self.get(folder).await?;
            let levels = options.levels.to_string();
            let mut query = vec![
                ("folder", folder.as_str()),
                ("prefix", prefix),
                ("levels", &levels),
            ];
            if options.directories_only {
                query.push(("dirsonly", "true"));
            }
            self.0
                .connection
                .get_json_with_query("browse selective index", "rest/db/browse/selective", &query)
                .await
        })
        .await
    }

    /// Read exactly one search page; preserve its cursor and reported has_more.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn search_selective(
        self,
        folder: &FolderId,
        options: &SelectiveSearchOptions,
    ) -> Result<SelectiveSearchPage> {
        crate::error::at_entry!("FoldersClient::search_selective", async move {
            let at_options = |error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "FoldersClient::search_selective",
                        Validate,
                        Some("options")
                    ),
                )
            };
            options.validate().map_err(at_options)?;
            let prefix = options
                .scope
                .protocol(self.0.folder_path_style()?)
                .map_err(at_options)?;
            self.0.system_status().await?;
            self.get(folder).await?;
            let limit = options.limit.to_string();
            let mut query = vec![
                ("folder", folder.as_str()),
                ("prefix", prefix),
                ("search", options.search.as_str()),
                ("limit", &limit),
            ];
            if options.directories_only {
                query.push(("dirsonly", "true"));
            }
            if let Some(cursor) = &options.cursor {
                query.push(("cursor", cursor));
            }
            let url = self
                .0
                .connection
                .management_url("rest/db/browse/selective", &query)?;
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    "search selective index",
                    reqwest::Method::GET,
                    url,
                    None,
                    false,
                )
                .await?;
            let page: SelectiveSearchPage =
                serde_json::from_slice(&bytes).map_err(|source| Error::InvalidResponse {
                    operation: "decode selective search page",
                    response: Some(ResponseDiagnostic::new(status, &bytes)),
                    issue: crate::ResponseIssue::Decode,
                    source: Some(crate::OpaqueError::new(
                        source,
                        crate::ErrorCategory::Transport,
                    )),
                    context: crate::error::context!("FoldersClient::search_selective", Receive),
                })?;
            if !page.search {
                return Err(Error::InvalidResponse {
                    operation: "validate selective search mode",
                    response: Some(ResponseDiagnostic::new(status, bytes)),
                    issue: crate::ResponseIssue::Decode,
                    source: None,
                    context: crate::error::context!("FoldersClient::search_selective", Receive),
                });
            }
            Ok(page)
        })
        .await
    }

    /// Read actual selective-mode settings without changing selections.
    ///
    /// # Errors
    ///
    /// Returns `FolderNotFound` if the selected folder is absent or propagates the configuration
    /// read failure.
    pub async fn selective_configuration(self, folder: &FolderId) -> Result<FolderSelectiveConfig> {
        crate::error::at_entry!("FoldersClient::selective_configuration", async move {
            #[derive(Deserialize)]
            struct Entry {
                id: FolderId,
                #[serde(flatten)]
                selective: FolderSelectiveConfig,
            }
            #[derive(Deserialize)]
            struct Config {
                folders: Vec<Entry>,
            }
            self.0.system_status().await?;
            let config: Config = self
                .0
                .connection
                .get_json("read folder selective configuration", "rest/config")
                .await?;
            config
                .folders
                .into_iter()
                .find(|x| x.id == *folder)
                .map(|x| x.selective)
                .ok_or_else(|| Error::FolderNotFound {
                    id: folder.clone(),
                    context: crate::error::context!(
                        "FoldersClient::selective_configuration",
                        Preflight
                    ),
                })
        })
        .await
    }

    /// Change only the mode flag. Readback does not establish feature entitlement
    /// or select any file; enabling it can leave files unselected.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn set_selective_enabled(
        self,
        folder: &FolderId,
        enabled: bool,
    ) -> Result<FolderSelectiveUpdate> {
        crate::error::at_entry!("FoldersClient::set_selective_enabled", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!(
                    "FoldersClient::set_selective_enabled",
                    Validate,
                    Some("folder")
                ),
            )?;
            let url = self.0.connection.folder_url(folder)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            self.get(folder).await?;
            self.0
                .connection
                .request_bytes(
                    "set folder selective mode",
                    reqwest::Method::PATCH,
                    url,
                    Some(&serde_json::json!({"selectiveEnabled":enabled})),
                    true,
                )
                .await?;
            let configuration = self
                .selective_configuration(folder)
                .await
                .map_err(|source| Error::MutationOutcomeUnknown {
                    operation: "read back changed selective mode",
                    source: Box::new(source),
                    context: crate::error::context!(
                        "FoldersClient::set_selective_enabled",
                        Dispatch
                    ),
                })?;
            Ok(FolderSelectiveUpdate {
                requested_mode_match: configuration.enabled == enabled,
                configuration,
            })
        })
        .await
    }

    /// Submit an explicit conditional selection request once. The fixed free
    /// engine returns LicenseRequired; licensed effects and root selection
    /// semantics have not yet passed native acceptance. Acknowledgement is not
    /// a receipt for file retention, removal, download or all-node completion.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn request_selection(
        self,
        folder: &FolderId,
        scope: &FolderScope,
        action: SelectiveAction,
    ) -> Result<SelectiveAcknowledgement> {
        crate::error::at_entry!("FoldersClient::request_selection", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!(
                    "FoldersClient::request_selection",
                    Validate,
                    Some("folder")
                ),
            )?;
            let path = scope
                .protocol(self.0.folder_path_style()?)
                .map_err(|error| {
                    crate::core::validation_at(
                        error,
                        crate::error::context!(
                            "FoldersClient::request_selection",
                            Validate,
                            Some("scope")
                        ),
                    )
                })?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            self.get(folder).await?;
            let url = self.0.selection_url(folder, path, action)?;
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    "request selective selection",
                    reqwest::Method::POST,
                    url,
                    None,
                    true,
                )
                .await?;
            Ok(SelectiveAcknowledgement {
                response: crate::ResponseReceipt::new(status, bytes),
            })
        })
        .await
    }

    /// Request selection or deselection for one exact indexed path and verify
    /// the native flags on the selected device. The mode must already be
    /// enabled. Pass `None` to check only `selected`. With `Some(true)` or
    /// `Some(false)`, the matching row's `exists_locally` must also equal that
    /// value. A false flag cannot prove deletion from disk.
    ///
    /// With `Deselect` and `Some(false)`, a row with both flags false yields
    /// `AlreadyMatched` and `expected_index_presence_observed = Some(true)`.
    /// A missing row at preflight yields `Ok(report)` with `NotSubmitted`,
    /// `PreconditionFailed` in `original` and no presence result. A missing row
    /// during verification fails the check in `observation_error`.
    ///
    /// An explicit `RemoveFromAll` request is never skipped based on this
    /// device's selection flag. It can affect every participating device.
    ///
    /// # Errors
    ///
    /// Invalid folder, target path or operation setup fails directly. In `Ok(report)`,
    /// inspect `outcome` and `original` for a skipped request, refusal or uncertain
    /// write. Check `observation_error` before relying on the index observation.
    pub async fn set_selective_path_and_verify(
        self,
        folder: &FolderId,
        path: &RelativeSubpath,
        action: SelectiveAction,
        expected_index_presence: Option<bool>,
        options: OperationOptions,
    ) -> Result<SelectivePathReport> {
        crate::error::at_entry!("FoldersClient::set_selective_path_and_verify", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!(
                    "FoldersClient::set_selective_path_and_verify",
                    Validate,
                    Some("folder")
                ),
            )?;
            const APPLY: &str = "set selective state for the indexed path";
            const VERIFY: &str = "check the selected path in the engine index";
            let style = self.0.folder_path_style()?;
            let path = crate::selective::logical_target_path(path, style).map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!(
                        "FoldersClient::set_selective_path_and_verify",
                        Validate,
                        Some("path")
                    ),
                )
            })?;
            let desired = action == SelectiveAction::Select;
            let (parent, name) = match path.rsplit_once('/') {
                Some((parent, name)) => {
                    (FolderScope::Subpath(RelativeSubpath::parse(parent)?), name)
                }
                None => (FolderScope::Root, path),
            };
            let url = self.0.selection_url(folder, path, action)?;
            let context = options.start()?;
            let dispatch = context.dispatch_deadline();
            let mut report = SelectivePathReport {
                outcome: SelectivePathOutcome::NotSubmitted,
                configuration: None,
                write: Default::default(),
                original: None,
                observed: None,
                expected_index_presence_observed: None,
                observation_error: None,
            };
            let mut before = None;
            let mut guard = None;
            let scope = SelectiveBrowseOptions::new(parent);
            let attempt = context
                .wait(dispatch, APPLY, async {
                    context.phase(OperationPhase::Checking);
                    guard = Some(self.0.connection.mutation_lock.lock().await);
                    before = Some(self.get(folder).await?);
                    let config = self.selective_configuration(folder).await?;
                    let enabled = config.enabled;
                    report.configuration = Some(config);
                    if !enabled {
                        return Err(Error::InvalidInput {
                            reason: "selective sync is disabled for the selected folder",
                            issue: crate::InputIssue::Format,
                            context: crate::error::context!(
                                "FoldersClient::set_selective_path_and_verify",
                                Validate,
                                Some("folder")
                            ),
                        });
                    }
                    let selected = self.0.observe_selective_child(folder, &scope, name).await?;
                    let current = self.get(folder).await?;
                    if before
                        .as_ref()
                        .is_none_or(|original| original.path != current.path)
                    {
                        return Err(Error::StateChanged {
                            kind: crate::ChangeKind::Configuration,
                            context: crate::error::context!(
                                "FoldersClient::set_selective_path_and_verify",
                                Observe
                            ),
                        });
                    }
                    let no_change =
                        action != SelectiveAction::RemoveFromAll && desired == selected.selected;
                    if no_change {
                        report.observed = Some(selected);
                        return Ok(None);
                    }
                    self.0.system_status().await?;
                    if tokio::time::Instant::now() >= dispatch {
                        return Err(Error::Timeout {
                            operation: APPLY,
                            source: None,
                            context: crate::error::context!(
                                "FoldersClient::set_selective_path_and_verify",
                                Receive
                            ),
                        });
                    }
                    let request =
                        self.0
                            .connection
                            .authorized_request(reqwest::Method::POST, url, None);
                    let response = self
                        .0
                        .connection
                        .send_workflow_write(APPLY, request, &context, &mut report.write, None)
                        .await?;
                    Ok(Some(SelectiveAcknowledgement {
                        response: crate::ResponseReceipt::new(response.status, response.body),
                    }))
                })
                .await;
            match workflow_write_result(APPLY, report.write, attempt) {
                Ok(None) => report.outcome = SelectivePathOutcome::AlreadyMatched,
                attempted => {
                    report.original = Some(attempted.and_then(|ack| {
                        ack.ok_or(Error::InternalInvariant {
                            context: crate::error::context!(
                                "FoldersClient::set_selective_path_and_verify",
                                Dispatch
                            ),
                        })
                    }));
                    if report.write.response_complete
                        && matches!(
                            report.original,
                            Some(Err(Error::Authentication { .. }
                                | Error::AccessDenied { .. }
                                | Error::LicenseRequired { .. }))
                        )
                    {
                        report.outcome = SelectivePathOutcome::Rejected;
                    } else if report.write.dispatched {
                        report.outcome = SelectivePathOutcome::Unconfirmed;
                    }
                }
            }
            if matches!(
                report.outcome,
                SelectivePathOutcome::AlreadyMatched | SelectivePathOutcome::Unconfirmed
            ) {
                let checked = context
                    .verify_write(VERIFY, async {
                        loop {
                            if let (Some(expected), Some(observed)) =
                                (expected_index_presence, &report.observed)
                            {
                                report.expected_index_presence_observed =
                                    Some(observed.exists_locally == expected);
                            }
                            if report
                                .observed
                                .as_ref()
                                .is_some_and(|entry| entry.selected == desired)
                                && report.expected_index_presence_observed != Some(false)
                            {
                                break Ok(());
                            }
                            let current = self.get(folder).await?;
                            if before
                                .as_ref()
                                .is_none_or(|original| original.path != current.path)
                                || !self.selective_configuration(folder).await?.enabled
                            {
                                report.outcome = SelectivePathOutcome::Unconfirmed;
                                return Err(Error::StateChanged {
                                    kind: crate::ChangeKind::Configuration,
                                    context: crate::error::context!(
                                        "FoldersClient::set_selective_path_and_verify",
                                        Observe
                                    ),
                                });
                            }
                            let snapshot =
                                self.0.observe_selective_child(folder, &scope, name).await?;
                            let matches = snapshot.selected == desired;
                            report.observed = Some(snapshot);
                            report.outcome = if matches {
                                if report.write.dispatched {
                                    SelectivePathOutcome::CurrentMatches
                                } else {
                                    SelectivePathOutcome::AlreadyMatched
                                }
                            } else {
                                SelectivePathOutcome::Unconfirmed
                            };
                            if !matches
                                || expected_index_presence.is_some_and(|expected| {
                                    report
                                        .observed
                                        .as_ref()
                                        .is_some_and(|current| current.exists_locally != expected)
                                })
                            {
                                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            }
                        }
                    })
                    .await;
                report.observation_error = checked.err();
            }
            drop(guard);
            context.phase(OperationPhase::Finished);
            Ok(report)
        })
        .await
    }
}
