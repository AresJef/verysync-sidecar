//! Explicit scheduling mutations and independent rate-setting readback.
use super::{workflow_write_result, Client};
use crate::{
    Error, FilePriorityReport, FilePriorityState, FolderId, FolderPullOrder,
    FolderSchedulingConfig, FolderSchedulingUpdate, GlobalBandwidthConfig, ListPage, NeedPage,
    OperationOptions, OperationPhase, ResponseDiagnostic, Result, SyncFileKind, TargetPath,
};
use reqwest::{Method, Url};
use serde::Deserialize;
use std::time::Duration;
use tokio::time::Instant;
impl Client {
    async fn verify_priority_scope(
        &self,
        folder: &FolderId,
        path: &TargetPath,
        generation: &str,
    ) -> Result<()> {
        let current = self.folders().get(folder).await?;
        if current.paused
            || &current.path != path
            || self.system_status().await?.start_time.as_deref() != Some(generation)
        {
            return Err(Error::StateChanged {
                kind: crate::ChangeKind::Configuration,
                context: crate::error::context!("NetworkClient::bandwidth_configuration", Observe),
            });
        }
        Ok(())
    }

    fn priority_url(&self, folder: &FolderId, file: &str, page: ListPage) -> Result<Url> {
        let number = page.number().to_string();
        let limit = page.per_page().to_string();
        self.connection.management_url(
            "rest/db/prio",
            &[
                ("folder", folder.as_str()),
                ("file", file),
                ("page", &number),
                ("perpage", &limit),
            ],
        )
    }
}
impl crate::network::NetworkClient<'_> {
    /// Read actual global byte-rate settings, without starting a transfer.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn bandwidth_configuration(self) -> Result<GlobalBandwidthConfig> {
        crate::error::at_entry!("NetworkClient::bandwidth_configuration", async move {
            #[derive(Deserialize)]
            struct Config {
                options: GlobalBandwidthConfig,
            }
            self.0.system_status().await?;
            let config: Config = self
                .0
                .connection
                .get_json("read global bandwidth configuration", "rest/config")
                .await?;
            Ok(config.options)
        })
        .await
    }
}

impl crate::folders::FoldersClient<'_> {
    /// Read the configured file pull order for an exact existing folder.
    ///
    /// # Errors
    ///
    /// Returns `FolderNotFound` if the selected folder is absent or propagates the configuration
    /// read failure.
    pub async fn scheduling_configuration(
        self,
        folder: &FolderId,
    ) -> Result<FolderSchedulingConfig> {
        crate::error::at_entry!("FoldersClient::scheduling_configuration", async move {
            #[derive(Deserialize)]
            struct Entry {
                id: FolderId,
                #[serde(flatten)]
                scheduling: FolderSchedulingConfig,
            }
            #[derive(Deserialize)]
            struct Config {
                folders: Vec<Entry>,
            }
            self.0.system_status().await?;
            let config: Config = self
                .0
                .connection
                .get_json("read folder scheduling configuration", "rest/config")
                .await?;
            config
                .folders
                .into_iter()
                .find(|x| x.id == *folder)
                .map(|x| x.scheduling)
                .ok_or_else(|| Error::FolderNotFound {
                    id: folder.clone(),
                    context: crate::error::context!(
                        "FoldersClient::scheduling_configuration",
                        Preflight
                    ),
                })
        })
        .await
    }

    /// Change one known file-order value without altering block order or
    /// cancelling an already active file. Readback is not queue execution.
    ///
    /// # Errors
    ///
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn set_pull_order(
        self,
        folder: &FolderId,
        order: &FolderPullOrder,
    ) -> Result<FolderSchedulingUpdate> {
        crate::error::at_entry!("FoldersClient::set_pull_order", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!("FoldersClient::set_pull_order", Validate, Some("folder")),
            )?;
            if matches!(order, FolderPullOrder::Unknown(_)) {
                return Err(Error::InvalidInput {
                    reason: "unknown folder pull order cannot be submitted",
                    issue: crate::InputIssue::Format,
                    context: crate::error::context!(
                        "FoldersClient::set_pull_order",
                        Validate,
                        Some("order")
                    ),
                });
            }
            let url = self.0.connection.folder_url(folder)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            self.get(folder).await?;
            self.0
                .connection
                .request_bytes(
                    "set folder file pull order",
                    reqwest::Method::PATCH,
                    url,
                    Some(&serde_json::json!({"order":order})),
                    true,
                )
                .await?;
            let configuration = self
                .scheduling_configuration(folder)
                .await
                .map_err(|source| Error::MutationOutcomeUnknown {
                    operation: "read back changed folder pull order",
                    source: Box::new(source),
                    context: crate::error::context!("FoldersClient::set_pull_order", Dispatch),
                })?;
            Ok(FolderSchedulingUpdate {
                requested_order_match: configuration.pull_order == *order,
                configuration,
            })
        })
        .await
    }

    /// Prioritize one visible waiting file once and independently read its
    /// current queue position. Use page one with a limit that includes that
    /// file. An active or first-queued file requires no write. After a
    /// successful reply, read the queue up to four times within the original
    /// deadline while the selected file is still waiting. If it leaves the
    /// page, check its contents separately.
    ///
    /// # Errors
    ///
    /// Folder ID, path conversion and page validation can fail before the first read.
    /// Invalid deadline setup returns `InvalidInput`. Inspect `Ok(report)` for the
    /// original result and subsequent evidence.
    /// Distinguish preflight failures and explicit refusals from a reported
    /// [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown) after dispatch.
    pub async fn prioritize_file_and_verify(
        self,
        folder: &FolderId,
        file: &crate::RelativeSubpath,
        first_page_limit: crate::PageSize,
        options: OperationOptions,
    ) -> Result<FilePriorityReport> {
        crate::error::at_entry!("FoldersClient::prioritize_file_and_verify", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!(
                    "FoldersClient::prioritize_file_and_verify",
                    Validate,
                    Some("folder")
                ),
            )?;
            const WRITE: &str = "prioritize the selected folder file";
            const CHECK: &str = "read the selected folder file's priority";
            let page = ListPage::new(1, first_page_limit.get())?;
            let relative = crate::selective::logical_target_path(file, self.0.folder_path_style()?)
                .map_err(|error| {
                    crate::core::validation_at(
                        error,
                        crate::error::context!(
                            "FoldersClient::prioritize_file_and_verify",
                            Validate,
                            Some("file")
                        ),
                    )
                })?;
            let url = self.0.priority_url(folder, relative, page)?;
            let context = options.start()?;
            let mut write = Default::default();
            let mut guard = None;
            let mut selected = None;
            let mut before = None;
            let mut no_write = None;
            let original = context
                .dispatch_write(self.0, &mut guard, WRITE, async {
                    let generation = self.0.system_status().await?.into_generation().ok_or(
                        Error::InvalidResponse {
                            issue: crate::ResponseIssue::MissingGeneration,
                            response: None,
                            source: None,
                            operation: "read engine generation",
                            context: crate::error::context!(
                                "FoldersClient::prioritize_file_and_verify",
                                Receive
                            ),
                        },
                    )?;
                    let config = self.get(folder).await?;
                    if config.paused {
                        return Err(Error::FolderPaused {
                            id: folder.clone(),
                            context: crate::error::context!(
                                "FoldersClient::prioritize_file_and_verify",
                                Preflight
                            ),
                        });
                    }
                    let need = self.0.sync().folder_need(folder, page).await?;
                    let state = file_priority(&need, relative, page)?;
                    self.0
                        .verify_priority_scope(folder, &config.path, &generation)
                        .await?;
                    before = Some(state);
                    if state != FilePriorityState::Waiting {
                        no_write = Some((state, need));
                        return Ok(None);
                    }
                    if Instant::now() >= context.dispatch_deadline() {
                        return Err(Error::Timeout {
                            operation: WRITE,
                            source: None,
                            context: crate::error::context!(
                                "FoldersClient::prioritize_file_and_verify",
                                Receive
                            ),
                        });
                    }
                    selected = Some((config.path, generation));
                    let request = self
                        .0
                        .connection
                        .authorized_request(Method::POST, url, None);
                    let reply = self
                        .0
                        .connection
                        .send_workflow_write(WRITE, request, &context, &mut write, None)
                        .await?;
                    decode_priority_page(reply.status, reply.body).map(Some)
                })
                .await;
            drop(guard);
            let original = workflow_write_result(WRITE, write, original);
            let later_reads = if matches!(original, Ok(Some(_))) {
                4
            } else {
                1
            };
            let refused = write.response_complete
                && matches!(
                    original,
                    Err(Error::Authentication { .. } | Error::AccessDenied { .. })
                );
            let original_position = original
                .as_ref()
                .ok()
                .and_then(Option::as_ref)
                .and_then(|response_page| file_priority(response_page, relative, page).ok());
            let mut report = FilePriorityReport {
                write,
                original,
                original_position,
                before,
                current: None,
                current_need: None,
                observation_error: None,
            };
            if let Some((state, need)) = no_write {
                report.current = Some(state);
                report.current_need = Some(need);
            }
            if let Some((path, generation)) = selected.filter(|_| write.dispatched && !refused) {
                let observed = context
                    .verify_write(CHECK, async {
                        let interval = Duration::from_millis(250);
                        let mut remaining_reads = later_reads;
                        loop {
                            self.0
                                .verify_priority_scope(folder, &path, &generation)
                                .await?;
                            let need = self.0.sync().folder_need(folder, page).await?;
                            let state = file_priority(&need, relative, page)?;
                            self.0
                                .verify_priority_scope(folder, &path, &generation)
                                .await?;
                            remaining_reads -= 1;
                            if state != FilePriorityState::Waiting
                                || remaining_reads == 0
                                || Instant::now() + interval >= context.deadline
                            {
                                return Ok((state, need));
                            }
                            tokio::time::sleep(interval).await;
                        }
                    })
                    .await;
                match observed {
                    Ok((state, need)) => {
                        report.current = Some(state);
                        report.current_need = Some(need);
                    }
                    Err(source) => report.observation_error = Some(source),
                }
            }
            context.phase(OperationPhase::Finished);
            Ok(report)
        })
        .await
    }

    /// Ask the engine to prioritize a relative file and return its actual need
    /// page. An active file is not preempted; absence from this page is unknown.
    ///
    /// # Errors
    ///
    /// Returns `FolderPaused` for a paused folder.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn prioritize_file(
        self,
        folder: &FolderId,
        file: &crate::RelativeSubpath,
        page: ListPage,
    ) -> Result<NeedPage> {
        crate::error::at_entry!("FoldersClient::prioritize_file", async move {
            crate::folders::validate_write_id(
                folder,
                crate::error::context!("FoldersClient::prioritize_file", Validate, Some("folder")),
            )?;
            let file = crate::selective::logical_target_path(file, self.0.folder_path_style()?)
                .map_err(|error| {
                    crate::core::validation_at(
                        error,
                        crate::error::context!(
                            "FoldersClient::prioritize_file",
                            Validate,
                            Some("file")
                        ),
                    )
                })?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            if self.get(folder).await?.paused {
                return Err(Error::FolderPaused {
                    id: folder.clone(),
                    context: crate::error::context!("FoldersClient::prioritize_file", Preflight),
                });
            }
            let url = self.0.priority_url(folder, file, page)?;
            let (status, bytes) = self
                .0
                .connection
                .request_bytes(
                    "prioritize folder file",
                    reqwest::Method::POST,
                    url,
                    None,
                    true,
                )
                .await?;
            decode_priority_page(status, bytes)
        })
        .await
    }
}

fn decode_priority_page(status: u16, bytes: Vec<u8>) -> Result<NeedPage> {
    serde_json::from_slice(&bytes).map_err(|_| Error::MutationOutcomeUnknown {
        operation: "decode prioritized need page",
        source: Box::new(Error::InvalidResponse {
            operation: "decode prioritized need page",
            response: Some(ResponseDiagnostic::new(status, bytes)),
            issue: crate::ResponseIssue::Decode,
            source: None,
            context: crate::error::context!("Client::connect", Receive),
        }),
        context: crate::error::context!("FoldersClient::prioritize_file", Dispatch),
    })
}

fn file_priority(
    page: &NeedPage,
    relative: &str,
    requested: ListPage,
) -> Result<FilePriorityState> {
    if page.page != Some(requested.number())
        || page.per_page != Some(u32::from(requested.per_page()))
    {
        return Err(Error::InvalidResponse {
            operation: "verify file priority in the selected need page",
            response: None,
            issue: crate::ResponseIssue::Shape,
            source: None,
            context: crate::ErrorContext::request("read file priority", crate::ErrorStage::Receive),
        });
    }
    let mut matches = page
        .progress
        .iter()
        .map(|file| (FilePriorityState::InProgress, file))
        .chain(page.queued.iter().enumerate().map(|(index, file)| {
            (
                if index == 0 {
                    FilePriorityState::FirstQueued
                } else {
                    FilePriorityState::Waiting
                },
                file,
            )
        }))
        .chain(
            page.rest
                .iter()
                .map(|file| (FilePriorityState::Waiting, file)),
        )
        .filter(|(_, file)| file.name == relative);
    let Some((state, file)) = matches.next() else {
        return Ok(FilePriorityState::Unobserved);
    };
    if matches.next().is_some()
        || file.kind != SyncFileKind::File
        || file.deleted == Some(true)
        || file.invalid == Some(true)
        || file.ignored == Some(true)
    {
        return Err(Error::InvalidResponse {
            operation: "verify file priority in the selected need page",
            response: None,
            issue: crate::ResponseIssue::Shape,
            source: None,
            context: crate::ErrorContext::request("read file priority", crate::ErrorStage::Receive),
        });
    }
    Ok(state)
}
